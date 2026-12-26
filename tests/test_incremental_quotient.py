import pytest
from structa import IncrementalMGQ, audit_minimal_quotient


def test_incremental_batches_match_full_snapshot_oracle():
    engine=IncrementalMGQ()
    u1=engine.apply(nodes=('a','a2','r','r2'),
        local_partitions={'iface':{'a':0,'a2':0}},
        operation_tables={'op':{(x,y):('r2' if (x,y)==('a2','a2') else 'r')
                               for x in ('a','a2','r','r2') for y in ('a','a2','r','r2')}},
        observations={x:{'kind':'same'} for x in ('a','a2','r','r2')},
        query_fields=('kind',),causal_edges={(x,y) for x in ('a','a2','r','r2') for y in ('a','a2','r','r2')})
    assert u1.revision==1 and ('r','r2') in u1.new_merges
    u2=engine.apply(nodes=('z',),observations={'z':{'kind':'same'}},
                    causal_edges={(x,'z') for x in ('a','a2','r','r2','z')})
    assert u2.revision==2 and not u2.removed_merges
    assert u2.report.classes == audit_minimal_quotient(
        ('a','a2','r','r2','z'),engine._partitions,engine._operations,
        engine._observations,engine._queries,engine._edges).classes


def test_rejects_duplicate_nodes_and_repeated_operation_rows():
    e=IncrementalMGQ()
    e.apply(nodes=('a',),observations={'a':{}},query_fields=())
    with pytest.raises(ValueError): e.apply(nodes=('a',))
    e.apply(operation_tables={'op':{('a','a'):'a'}})
    with pytest.raises(ValueError): e.apply(operation_tables={'op':{('a','a'):'a'}})


def test_query_contract_cannot_be_silently_changed():
    e=IncrementalMGQ(); e.apply(nodes=('a',),observations={'a':{'q':1}},query_fields=('q',))
    with pytest.raises(ValueError): e.apply(query_fields=('other',))


def test_explicit_merge_retraction_and_node_retraction_are_transactional():
    engine=IncrementalMGQ()
    engine.apply(nodes=('a','b','c'),
                 observations={x:{'kind':'same'} for x in ('a','b','c')},
                 query_fields=('kind',))
    merged=engine.merge_nodes(('a','b'))
    assert merged.report.classes['a']==merged.report.classes['b']
    retracted=engine.retract(local_partitions={'explicit_merge':('a','b')})
    assert retracted.report.classes['a']!=retracted.report.classes['b']
    engine.retract(nodes=('c',))
    assert set(engine.report.classes)=={'a','b'}


def test_rollback_to_snapshot_creates_new_revision():
    engine=IncrementalMGQ()
    first=engine.apply(nodes=('a','b'),
                       observations={'a':{'k':'x'},'b':{'k':'x'}},
                       query_fields=('k',))
    first_commit=engine.commitment if hasattr(engine,'commitment') else engine._commitment
    engine.merge_nodes(('a','b'))
    assert engine.report.classes['a']==engine.report.classes['b']
    rolled=engine.rollback_to(first.revision)
    assert rolled.revision==3
    assert engine.revision==3
    assert engine.report.classes['a']!=engine.report.classes['b']
    assert (engine.commitment if hasattr(engine,'commitment') else engine._commitment)==first_commit


def test_expected_revision_rejects_concurrent_stale_writer():
    from structa import RevisionConflict
    engine=IncrementalMGQ()
    engine.apply(nodes=('a',),observations={'a':{'k':'x'}},query_fields=('k',))
    with pytest.raises(RevisionConflict) as exc:
        engine.apply(nodes=('b',),observations={'b':{'k':'x'}},
                     expected_revision=0)
    assert exc.value.expected==0 and exc.value.actual==1


def test_concurrent_writers_are_serialized_and_keep_distinct_nodes():
    import threading
    engine=IncrementalMGQ()
    engine.apply(nodes=('base',),observations={'base':{'k':'x'}},query_fields=('k',))
    errors=[]
    barrier=threading.Barrier(8)
    def writer(index):
        try:
            barrier.wait()
            engine.apply(nodes=(f'n{index}',),
                         observations={f'n{index}':{'k':'x'}},
                         expected_revision=1)
        except Exception as e:
            errors.append(e)
    threads=[threading.Thread(target=writer,args=(i,)) for i in range(8)]
    for thread in threads: thread.start()
    for thread in threads: thread.join()
    assert len(errors)==7
    assert all(isinstance(error, __import__('structa').RevisionConflict) for error in errors)
    assert len(engine.report.classes)==2
    assert 'base' in engine.report.classes
