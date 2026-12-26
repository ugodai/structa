import random
from structa import IncrementalMGQ, audit_minimal_quotient


def test_seeded_random_append_sequences_match_full_oracle_every_revision():
    rng=random.Random(20261224)
    e=IncrementalMGQ(); nodes=[]; observations={}; partitions={}; ops={}; edges=set()
    for rev in range(1,9):
        batch=tuple(f'n{rev}_{i}' for i in range(4)); nodes.extend(batch)
        observations.update({x:{'kind':'constant'} for x in batch})
        # Introduce deterministic local equalities and total operation rows.
        if len(nodes)>=2 and rev%2==0:
            partitions.setdefault('iface',{})[nodes[-2]]=rev
            partitions['iface'][nodes[-1]]=rev
        table=ops.setdefault('op',{})
        for a in batch:
            for b in nodes:
                table[(a,b)]=rng.choice(nodes)
                table[(b,a)]=rng.choice(nodes)
        # Fully saturated causal relation ensures quotient compatibility.
        edges={(a,b) for a in nodes for b in nodes}
        u=e.apply(nodes=batch,local_partitions={'iface':{x:v for x,v in partitions.get('iface',{}).items() if x in batch}},
                  operation_tables={'op':{k:v for k,v in table.items() if k[0] in batch or k[1] in batch}},
                  observations={x:observations[x] for x in batch},query_fields=('kind',) if rev==1 else None,
                  causal_edges=edges)
        oracle=audit_minimal_quotient(nodes,partitions,ops,observations,('kind',),edges)
        assert u.report.classes==oracle.classes
        assert not u.removed_merges


def test_unaffected_operation_rows_are_not_rescanned_on_unrelated_append():
    e=IncrementalMGQ()
    base=('a','b','r','s')
    table={(a,b):'r' for a in base for b in base}
    first=e.apply(nodes=base,operation_tables={'op':table},
                  observations={x:{'k':'v'} for x in base},query_fields=('k',),
                  causal_edges={(a,b) for a in base for b in base})
    assert first.inspected_operation_rows > 0
    second=e.apply(nodes=('unrelated',),observations={'unrelated':{'k':'v'}},
                   causal_edges={(a,'unrelated') for a in base+('unrelated',)})
    assert second.inspected_operation_rows == 0


def test_new_operation_rows_are_indexed_even_when_arguments_are_old_nodes():
    e=IncrementalMGQ()
    base=('a','a2','b','b2','r','r2')
    local={'iface':{'a':0,'a2':0,'b':1,'b2':1}}
    full={(x,y):'r' for x in base for y in base if (x,y)!=('a2','b2')}
    e.apply(nodes=base,local_partitions=local,operation_tables={'op':full},
            observations={x:{'k':'v'} for x in base},query_fields=('k',),
            causal_edges={(x,y) for x in base for y in base})
    # A new row over old arguments has equivalent inputs to an existing row;
    # its newly appended result must be merged into the old output class.
    e.apply(nodes=('new_result',),
            operation_tables={'op':{('a2','b2'):'new_result'}},
            observations={'new_result':{'k':'v'}},
            causal_edges={(x,y) for x in base+('new_result',) for y in base+('new_result',)})
    assert e.report.classes['new_result']==e.report.classes['r']


def test_integrated_causal_index_matches_full_closure_each_revision():
    from structa.quotient.minimal_quotient import _reachability
    e=IncrementalMGQ()
    first_nodes=('a','b','c')
    first_edges={('a','b'),('b','c')}
    u1=e.apply(nodes=first_nodes,observations={x:{'k':'v'} for x in first_nodes},
               query_fields=('k',),causal_edges=first_edges)
    assert u1.inserted_causal_edges==2
    assert u1.changed_causal_rows>0
    second_edges={('c','d'),('a','d')}
    all_edges=first_edges|second_edges
    u2=e.apply(nodes=('d',),observations={'d':{'k':'v'}},causal_edges=second_edges)
    assert u2.inserted_causal_edges==2
    assert e._reachability.pairs()==_reachability(first_nodes+('d',),all_edges)


def test_canonical_commitment_is_independent_of_ingestion_order():
    nodes=('a','b','c','d')
    parts={'iface':{'a':0,'b':0,'c':1,'d':1}}
    ops={'op':{(a,b):None for a in nodes for b in nodes}}
    obs={x:{'kind':'same'} for x in nodes}
    edges={('a','b'),('b','c'),('c','d')}
    left=IncrementalMGQ().apply(nodes=nodes,local_partitions=parts,
        operation_tables=ops,observations=obs,query_fields=('kind',),causal_edges=edges)
    right=IncrementalMGQ().apply(nodes=tuple(reversed(nodes)),
        local_partitions={'iface':dict(reversed(list(parts['iface'].items())))},
        operation_tables=ops,observations=obs,query_fields=('kind',),causal_edges=edges)
    assert left.commitment==right.commitment


def test_seeded_batch_permutations_preserve_final_classes_and_commitment():
    import itertools
    nodes=('a','b','c','d')
    edges={(a,b) for a in nodes for b in nodes}
    expected=None
    # Exhaust all node arrival orders; partition and observations are attached
    # as their nodes arrive, while the final semantic input set is identical.
    for order in itertools.permutations(nodes):
        engine=IncrementalMGQ()
        for node in order:
            engine.apply(nodes=(node,),
                local_partitions={'iface': {node: 0 if node in ('a','b') else 1}},
                observations={node:{'kind':'constant'}},
                query_fields=('kind',) if engine.revision==0 else None,
                causal_edges={(a,b) for a in order[:order.index(node)+1]
                              for b in order[:order.index(node)+1]})
        result=(frozenset(tuple(sorted((a,b))) for a in nodes for b in nodes
                          if engine.report.classes[a]==engine.report.classes[b]),
                engine.report.feasible, engine.commitment if hasattr(engine,'commitment') else engine._commitment)
        if expected is None: expected=result
        assert result==expected


def test_rejected_validation_does_not_advance_revision_or_commitment():
    import pytest
    engine=IncrementalMGQ()
    engine.apply(nodes=('a',),observations={'a':{'kind':'x'}},query_fields=('kind',))
    before=(engine.revision,engine._commitment,dict(engine.report.classes))
    with pytest.raises(ValueError):
        engine.apply(nodes=('b',),observations={'b':{'kind':'y'}},causal_edges={('a','missing')})
    assert (engine.revision,engine._commitment,dict(engine.report.classes))==before


def test_binary_commitment_is_order_independent_and_has_fixed_vector():
    from structa.dag.commitment import encode_mgq_state, mgq_commitment
    state=dict(classes=[['a','b'],['c']], causal_edges={('a','c')},
        query_fields=('kind',), operations={'op':{('a','c'):'c'}},
        observations={'a':{'kind':'x'},'b':{'kind':'x'},'c':{'kind':'y'}},
        partitions={'iface':{'a':0,'b':0,'c':1}})
    encoded=encode_mgq_state(**state)
    assert encoded.hex() == '535452554354412d4d47512d53544154450000010000000000000002000000000000001600000000000000010000000000000006050000000163000000000000002400000000000000020000000000000006050000000161000000000000000605000000016200000000000000010000000000000024000000000000000200000000000000060500000001610000000000000006050000000163000000000000000100000000000000046b696e640000000000000001000000000000003c000000000000000400000000000000026f70000000000000000605000000016100000000000000060500000001630000000000000006050000000163000000000000000300000000000000310000000000000002000000000000000605000000016100000000000000130700000001000000046b696e6405000000017800000000000000310000000000000002000000000000000605000000016200000000000000130700000001000000046b696e6405000000017800000000000000310000000000000002000000000000000605000000016300000000000000130700000001000000046b696e64050000000179000000000000000300000000000000310000000000000003000000000000000569666163650000000000000006050000000161000000000000000603000000000000000000000000310000000000000003000000000000000569666163650000000000000006050000000162000000000000000603000000000000000000000000320000000000000003000000000000000569666163650000000000000006050000000163000000000000000703000000000101'
    commitment=mgq_commitment(**state)
    assert commitment == 'cb2810d0939e0c6370d2d2b0982f617e407336fdef070c3dc2a52fb28af14cb2'
    permuted=dict(classes=[['c'],['b','a']], causal_edges={('a','c')},
        query_fields=('kind',), operations={'op':{('a','c'):'c'}},
        observations={'c':{'kind':'y'},'b':{'kind':'x'},'a':{'kind':'x'}},
        partitions={'iface':{'c':1,'b':0,'a':0}})
    assert encode_mgq_state(**permuted)==encoded
    assert mgq_commitment(**permuted)==commitment


def test_binary_commitment_rejects_unsupported_python_objects():
    from structa.dag.commitment import mgq_commitment
    from structa.dag.encoding import CanonicalEncodingError
    import pytest
    with pytest.raises(CanonicalEncodingError):
        mgq_commitment(classes=[[object()]],causal_edges=set(),query_fields=(),
                       operations={},observations={},partitions={})


def test_binary_mgq_state_has_strict_language_neutral_decoder():
    from structa import encode_mgq_state, decode_mgq_state
    state=dict(classes=[['a','b'],['c']], causal_edges={('a','c')},
        query_fields=('kind',), operations={'op':{('a','c'):'c'}},
        observations={'a':{'kind':'x'},'b':{'kind':'x'},'c':{'kind':'y'}},
        partitions={'iface':{'a':0,'b':0,'c':1}})
    encoded=encode_mgq_state(**state)
    decoded=decode_mgq_state(encoded)
    assert decoded['query_fields']==('kind',)
    assert decoded['operations']=={'op':{('a','c'):'c'}}
    assert encode_mgq_state(**decoded)==encoded


def test_quotient_dynamics_records_growth_merge_and_stability():
    e=IncrementalMGQ()
    u1=e.apply(nodes=('a','b'),observations={'a':{'k':'x'},'b':{'k':'x'}},
               query_fields=('k',))
    assert u1.structural_change.kind=='growth_without_merge'
    assert u1.structural_change.before_class_count==0
    assert u1.structural_change.after_class_count==2
    u2=e.apply(nodes=('c',),local_partitions={'iface':{'a':0,'b':0}},
               observations={'c':{'k':'x'}})
    assert u2.structural_change.kind=='merge'
    assert len(u2.structural_change.merge_events)==1
    event=u2.structural_change.merge_events[0]
    assert set(event.resulting_class)=={'a','b'}
    assert len(event.merged_previous_classes)==2
    u3=e.apply(nodes=('d',),observations={'d':{'k':'x'}})
    assert u3.structural_change.kind=='growth_without_merge'
    u4=e.apply()
    assert u4.structural_change.kind=='no_quotient_change'
    assert len(e.dynamics.snapshots)==4
    assert len(e.dynamics.merge_events)==1


def test_quotient_dynamics_detects_operation_induced_merge():
    e=IncrementalMGQ()
    e.apply(nodes=('a','b','x','y'),observations={n:{'k':'v'} for n in ('a','b','x','y')},query_fields=('k',))
    u=e.apply(local_partitions={'iface':{'a':0,'b':0}},
        operation_tables={'f':{('a','x'):'x',('b','x'):'y'}})
    assert u.structural_change.kind=='merge'
    assert any(set(ev.resulting_class)=={'x','y'} for ev in u.structural_change.merge_events)


def test_quotient_transition_graph_deduplicates_convergent_states():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    g=QuotientTransitionGraph()
    p0=(('a',),('b',))
    p1=(('a','b'),)
    v0,_=g.observe(1,p0,'growth_without_merge','c1')
    v1,_=g.observe(2,p1,'merge','c2')
    v2,_=g.observe(3,p0,'repartition','c3')
    v3,_=g.observe(4,p1,'merge','c4')
    assert v0==v2 and v1==v3
    assert len(g.vertices)==2
    assert len(g.edges)==3
    assert g.reachable(v0,v1)
    assert g.reachable(v1,v0)
    assert len(g.transitions_between(v0,v1))==2


def test_incremental_mgq_exposes_quotient_transition_graph():
    e=IncrementalMGQ()
    e.apply(nodes=('a','b'),observations={'a':{'k':'x'},'b':{'k':'y'}},query_fields=('k',))
    e.apply(local_partitions={'iface':{'a':0,'b':0}})
    graph=e.dynamics.transition_graph
    assert len(graph.vertices)==2
    assert len(graph.edges)==1
    assert graph.edges[0].kind=='merge'
    assert graph.reachable(0,1)


def test_structural_branch_analysis_detects_divergence_convergence_and_separation():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.quotient.structural_branches import StructuralBranchAnalysis
    g=QuotientTransitionGraph()
    parts=[(('a',),),(('b',),),(('c',),),(('d',),),(('e',),)]
    ids=[g.add_vertex(p) for p in parts]
    # A -> B/C -> D, while E remains disconnected.
    for rev,(a,b) in enumerate(((0,1),(0,2),(1,3),(2,3)),start=10):
        g.add_transition(ids[a],ids[b],rev,'admissible_fixture',str(rev))
    report=StructuralBranchAnalysis(g).analyze()
    assert report.divergence_points==(0,)
    assert (1,2,(3,)) in report.convergence_pairs
    assert (0,4) in report.observed_incomparable_pairs
    assert report.vertex_count==5
    assert report.strongly_connected_components==()


def test_structural_branch_analysis_reports_observed_cycles_as_scc():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.quotient.structural_branches import StructuralBranchAnalysis
    g=QuotientTransitionGraph()
    p=[(('a',),),(('b',),)]
    for rev,i in enumerate((0,1,0),1): g.observe(rev,p[i],'observed',str(rev))
    report=StructuralBranchAnalysis(g).analyze()
    assert report.strongly_connected_components==((0,1),)
    assert report.observed_incomparable_pairs==()


def test_structural_invariants_prove_carrier_separation_under_merge_only_system():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.witness.structural_invariants import StructuralInvariantAnalysis
    g=QuotientTransitionGraph()
    a=g.add_vertex((('a',),('b',)))
    b=g.add_vertex((('a','b'),))
    c=g.add_vertex((('x',),))
    g.add_transition(a,b,1,'merge','c1')
    report=StructuralInvariantAnalysis(g).analyze()
    assert report.validated_edges==(0,)
    cert=next(x for x in report.certificates if x.source==a and x.target==c and x.invariant=='carrier')
    assert cert.conclusion=='mutually_unreachable'


def test_structural_invariants_use_monotone_class_count_for_one_way_separation():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.witness.structural_invariants import StructuralInvariantAnalysis
    g=QuotientTransitionGraph()
    merged=g.add_vertex((('a','b'),))
    split=g.add_vertex((('a',),('b',)))
    report=StructuralInvariantAnalysis(g).analyze()
    cert=next(x for x in report.certificates if x.invariant=='class_count')
    assert (cert.source,cert.target)==(merged,split)
    assert cert.conclusion=='source_cannot_reach_target'


def test_structural_invariants_reject_non_coarsening_edge():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.witness.structural_invariants import StructuralInvariantAnalysis
    g=QuotientTransitionGraph()
    a=g.add_vertex((('a','b'),))
    b=g.add_vertex((('a',),('b',)))
    g.add_transition(a,b,1,'claimed_merge','c1')
    report=StructuralInvariantAnalysis(g).analyze()
    assert report.rejected_edges==((0,'transition is not a merge-only coarsening'),)


def test_transformation_system_split_only_has_reverse_class_count_monotonicity():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.witness.structural_invariants import StructuralInvariantAnalysis, TransformationSystem
    g=QuotientTransitionGraph()
    merged=g.add_vertex((('a','b'),))
    split=g.add_vertex((('a',),('b',)))
    g.add_transition(merged,split,1,'split','c1')
    report=StructuralInvariantAnalysis(g,TransformationSystem.split_only()).analyze()
    assert report.validated_edges==(0,)
    cert=next(x for x in report.certificates if x.invariant=='class_count')
    assert (cert.source,cert.target)==(split,merged)


def test_transformation_system_merge_split_removes_class_count_certificate():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.witness.structural_invariants import StructuralInvariantAnalysis, TransformationSystem
    g=QuotientTransitionGraph()
    g.add_vertex((('a','b'),))
    g.add_vertex((('a',),('b',)))
    report=StructuralInvariantAnalysis(g,TransformationSystem.merge_split()).analyze()
    assert not any(x.invariant=='class_count' for x in report.certificates)


def test_carrier_changing_system_does_not_claim_carrier_invariant():
    from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
    from structa.witness.structural_invariants import StructuralInvariantAnalysis, TransformationSystem
    g=QuotientTransitionGraph()
    a=g.add_vertex((('a',),))
    b=g.add_vertex((('a',),('b',)))
    g.add_transition(a,b,1,'add-relatum','c1')
    report=StructuralInvariantAnalysis(g,TransformationSystem.carrier_changing()).analyze()
    assert report.validated_edges==(0,)
    assert not any(x.invariant=='carrier' for x in report.certificates)


def test_rewrite_witness_merge_is_replayable_and_verifiable():
    from structa.witness.rewrite_witness import create_witness, verify_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only()
    before=(('a',),('b',))
    after=(('a','b'),)
    witness=create_witness(before,after,system,'same interface constraint')
    result=verify_witness(witness,system)
    assert witness.operation=='merge'
    assert set(witness.affected_relata)=={'a','b'}
    assert result.valid and result.errors==()


def test_rewrite_witness_rejects_split_under_merge_only_system():
    from dataclasses import replace
    from structa.witness.rewrite_witness import create_witness, verify_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only()
    witness=create_witness((('a','b'),),(('a',),('b',)),system)
    result=verify_witness(witness,system)
    assert not result.valid
    assert 'split is not permitted' in result.errors


def test_rewrite_witness_detects_tampered_operation_and_affected_relata():
    from dataclasses import replace
    from structa.witness.rewrite_witness import create_witness, verify_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only()
    witness=create_witness((('a',),('b',)),(('a','b'),),system)
    tampered=replace(witness,operation='split',affected_relata=('a',))
    result=verify_witness(tampered,system)
    assert not result.valid
    assert 'operation label does not match before/after partitions' in result.errors
    assert 'affected relata do not match the rewrite' in result.errors


def test_rewrite_witness_checks_add_and_remove_capabilities_separately():
    from structa.witness.rewrite_witness import create_witness, verify_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.carrier_changing()
    add=create_witness((('a',),),(('a',),('b',)),system)
    remove=create_witness((('a',),('b',)),(('a',),),system)
    assert verify_witness(add,system).valid
    assert verify_witness(remove,system).valid


def test_witness_backed_graph_accepts_verified_edge_and_reachability():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only()
    graph=WitnessBackedTransitionGraph(system)
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    witness=create_witness(before,after,system,'merge compatible classes')
    result=graph.add_transition(a,b,1,'merge','commit-1',witness)
    assert result.accepted and result.verification.valid
    assert graph.reachable(a,b)
    assert graph.edges[0].witness == witness
    assert len(graph.edges[0].witness_hash)==64
    assert len(graph.edges[0].transition_commitment)==64
    assert graph.verify_transition(graph.edges[0]).valid


def test_witness_backed_graph_rejects_invalid_witness_without_edge():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only()
    graph=WitnessBackedTransitionGraph(system)
    before=(('a','b'),); after=(('a',),('b',))
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    witness=create_witness(before,after,system)
    result=graph.add_transition(a,b,1,'split','commit-1',witness)
    assert not result.accepted
    assert 'split is not permitted' in result.verification.errors
    assert graph.edges == () and not graph.reachable(a,b)


def test_witness_backed_graph_rejects_endpoint_mismatch():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only()
    graph=WitnessBackedTransitionGraph(system)
    a=graph.add_vertex((('a',),('b',)))
    b=graph.add_vertex((('a','b'),))
    wrong=create_witness((('x',),('y',)),(('x','y'),),system)
    result=graph.add_transition(a,b,1,'merge','commit-1',wrong)
    assert not result.accepted
    assert 'witness before-state does not match source vertex' in result.verification.errors
    assert 'witness after-state does not match target vertex' in result.verification.errors
    assert graph.edges == ()


def test_rewrite_witness_canonical_encoding_and_hash_are_order_independent():
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.witness_encoding import encode_rewrite_witness, rewrite_witness_hash
    system=TransformationSystem.merge_only()
    a=create_witness((('a',),('b',)),(('a','b'),),system,'merge')
    b=create_witness((('b',),('a',)),(('b','a'),),system,'merge')
    assert encode_rewrite_witness(a)==encode_rewrite_witness(b)
    assert rewrite_witness_hash(a)==rewrite_witness_hash(b)


def test_witnessed_transition_commitment_binds_both_endpoints_and_witness():
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.witness_encoding import witnessed_transition_commitment
    w=create_witness((('a',),('b',)),(('a','b'),),TransformationSystem.merge_only(),'merge')
    a='00'*32; b='11'*32
    c=witnessed_transition_commitment(a,w,b)
    assert c==witnessed_transition_commitment(a,w,b)
    assert c!=witnessed_transition_commitment('22'*32,w,b)
    assert c!=witnessed_transition_commitment(a,w,'33'*32)


def test_witnessed_transition_commitment_rejects_malformed_endpoint_commitments():
    import pytest
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.witness_encoding import witnessed_transition_commitment
    from structa.dag.encoding import CanonicalEncodingError
    w=create_witness((('a',),),(('a',),),TransformationSystem.merge_only())
    with pytest.raises(CanonicalEncodingError):
        witnessed_transition_commitment('not-a-hash',w,'00'*32)


def test_rewrite_witness_v2_golden_vectors():
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.witness_encoding import encode_rewrite_witness, rewrite_witness_hash, witnessed_transition_commitment
    witness=create_witness((('a',),('b',)),(('a','b'),),
                           TransformationSystem.merge_only(),'merge')
    assert rewrite_witness_hash(witness).hex() == '98d8f5ee724f6be0f688790241dd3aaa398eb70ffdcbc4f62e71695c4b7785be'
    assert witnessed_transition_commitment('00'*32,witness,'11'*32) == 'ea18e4f331981bb07bfcd45d226b6ba83b97467575f032f4aaea2915d9b24924'
    assert encode_rewrite_witness(witness).startswith(b'STRUCTA-REWRITE-WITNESS\0\x00\x02')


def test_witness_graph_detects_tampered_transition_commitment():
    from dataclasses import replace
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only(); graph=WitnessBackedTransitionGraph(system)
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    witness=create_witness(before,after,system)
    assert graph.add_transition(a,b,1,'merge','ignored',witness).accepted
    tampered=replace(graph.edges[0],transition_commitment='ff'*32,commitment='ff'*32)
    result=graph.verify_transition(tampered)
    assert not result.valid and 'transition commitment mismatch' in result.errors


def test_witness_graph_requires_endpoint_state_commitments():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    system=TransformationSystem.merge_only(); graph=WitnessBackedTransitionGraph(system)
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph._graph.add_vertex(after)
    witness=create_witness(before,after,system)
    result=graph.add_transition(a,b,1,'merge','ignored',witness)
    assert not result.accepted
    assert 'source and target vertices must have state commitments' in result.verification.errors


def test_partition_state_commitment_is_canonical_and_golden():
    from structa.witness.state_encoding import encode_partition_state, partition_state_commitment
    a=(('a',),('b','c')); b=(('c','b'),('a',))
    assert encode_partition_state(a)==encode_partition_state(b)
    assert partition_state_commitment(a)==partition_state_commitment(b)
    assert partition_state_commitment(a)=='6f9b40e3478b9796d0096bef37215a90246adce25683b185d6ceedc8fe8b1bb1'


def test_witness_graph_audit_detects_vertex_commitment_corruption():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.structural_invariants import TransformationSystem
    graph=WitnessBackedTransitionGraph(TransformationSystem.merge_only())
    v=graph.add_vertex((('a',),))
    assert graph.audit().valid
    graph._state_commitments[v]='ff'*32
    report=graph.audit()
    assert not report.valid and 'vertex 0: state commitment mismatch' in report.errors


def test_witness_graph_audit_detects_edge_corruption():
    from dataclasses import replace
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    graph=WitnessBackedTransitionGraph(TransformationSystem.merge_only())
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    witness=create_witness(before,after,graph.system)
    assert graph.add_transition(a,b,1,'merge','ignored',witness).accepted
    graph._edges[0]=replace(graph.edges[0],witness_hash='ff'*32)
    report=graph.audit()
    assert not report.valid and any('witness hash mismatch' in e for e in report.errors)


def test_graph_snapshot_manifest_independent_verification_and_golden_root():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.graph_integrity import verify_graph_snapshot
    system=TransformationSystem.merge_only(); graph=WitnessBackedTransitionGraph(system)
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    w=create_witness(before,after,system,'merge')
    assert graph.add_transition(a,b,1,'merge','ignored',w).accepted
    snapshot=graph.export_snapshot(); manifest=graph.integrity_manifest()
    result=verify_graph_snapshot(snapshot,manifest)
    assert result.valid
    assert result.graph_root==manifest.graph_root
    assert manifest.graph_root=='1a74ce58257b5b098708deec96bd434d2bad52a0ded1ccc5d45b2823ff6338e2'


def test_independent_graph_verifier_detects_snapshot_and_manifest_corruption():
    from dataclasses import replace
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.graph_integrity import verify_graph_snapshot
    system=TransformationSystem.merge_only(); graph=WitnessBackedTransitionGraph(system)
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    graph.add_transition(a,b,1,'merge','ignored',create_witness(before,after,system))
    snap=graph.export_snapshot(); manifest=graph.integrity_manifest()
    bad=replace(manifest,graph_root='ff'*32)
    assert not verify_graph_snapshot(snap,bad).valid
    badsnap=replace(snap,vertices=(replace(snap.vertices[0],partition=(('z',),)),)+snap.vertices[1:])
    assert not verify_graph_snapshot(badsnap,manifest).valid


def test_graph_snapshot_and_manifest_binary_roundtrip_is_byte_exact():
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.rewrite_witness import create_witness
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.graph_integrity import encode_graph_snapshot, decode_graph_snapshot, encode_integrity_manifest, decode_integrity_manifest, verify_graph_snapshot
    system=TransformationSystem.merge_only(); graph=WitnessBackedTransitionGraph(system)
    before=(('a',),('b',)); after=(('a','b'),)
    a=graph.add_vertex(before); b=graph.add_vertex(after)
    graph.add_transition(a,b,1,'merge','ignored',create_witness(before,after,system,'roundtrip'))
    snap=graph.export_snapshot(); manifest=graph.integrity_manifest()
    raw=encode_graph_snapshot(snap); parsed=decode_graph_snapshot(raw)
    assert encode_graph_snapshot(parsed)==raw
    mraw=encode_integrity_manifest(manifest); mparsed=decode_integrity_manifest(mraw)
    assert encode_integrity_manifest(mparsed)==mraw
    assert verify_graph_snapshot(parsed,mparsed).valid


def test_snapshot_decoder_rejects_truncation_trailing_and_bad_magic():
    import pytest
    from structa.dag.encoding import CanonicalEncodingError
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.graph_integrity import encode_graph_snapshot, decode_graph_snapshot
    graph=WitnessBackedTransitionGraph(TransformationSystem.merge_only())
    graph.add_vertex((('a',),)); data=encode_graph_snapshot(graph.export_snapshot())
    for bad in (data[:-1], data+b'\0', b'X'+data[1:]):
        with pytest.raises(CanonicalEncodingError): decode_graph_snapshot(bad)


def test_sqlite_anchor_store_append_chain_and_restart(tmp_path):
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.graph_integrity import build_integrity_manifest
    from structa.anchoring.anchor_store import SQLiteAnchorStore, verify_anchor_history
    graph=WitnessBackedTransitionGraph(TransformationSystem.merge_only())
    graph.add_vertex((('a',),)); snap=graph.export_snapshot(); manifest=build_integrity_manifest(snap)
    path=tmp_path/'anchors.sqlite'; store=SQLiteAnchorStore(path)
    first=store.append('demo-graph',manifest,'2026-12-24T00:00:00Z')
    assert first.sequence==1 and first.previous_record_hash=='00'*32
    assert verify_anchor_history(store.history('demo-graph')).valid
    store2=SQLiteAnchorStore(path)
    assert store2.get('demo-graph')==first
    import pytest
    with pytest.raises(ValueError): store2.append('demo-graph',manifest)


def test_anchor_store_detects_rollback_fork_and_snapshot_mismatch(tmp_path):
    from dataclasses import replace
    from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph
    from structa.witness.structural_invariants import TransformationSystem
    from structa.witness.graph_integrity import build_integrity_manifest
    from structa.anchoring.anchor_store import SQLiteAnchorStore, verify_anchor_history, verify_snapshot_against_anchor
    graph=WitnessBackedTransitionGraph(TransformationSystem.merge_only()); graph.add_vertex((('a',),))
    snap=graph.export_snapshot(); manifest=build_integrity_manifest(snap)
    store=SQLiteAnchorStore(tmp_path/'a.sqlite'); record=store.append('g',manifest)
    assert verify_snapshot_against_anchor(snap,manifest,record).valid
    assert not verify_snapshot_against_anchor(snap,manifest,replace(record,graph_root='ff'*32)).valid
    assert not verify_anchor_history((replace(record,sequence=2),)).valid
    assert not verify_anchor_history((record,replace(record,sequence=2,previous_record_hash='ff'*32))).valid


def test_anchor_record_hash_golden_vector():
    from structa.anchoring.anchor_store import anchor_record_hash
    assert anchor_record_hash('demo-graph',1,'11'*32,'22'*32,'00'*32,
        '2026-12-24T00:00:00Z') == '46d6be2516fc88bce46253022e813cd1eb50b68e552ea28ea8e9e5e72ab5a341'
