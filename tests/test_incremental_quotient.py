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
