import pytest
from structa import audit_interface_stability


def test_local_partitions_generate_least_global_equivalence_and_stable_case():
    xs=('a','b','c','d')
    parts={'left':{'a':'x','b':'x'},'right':{'b':'y','c':'y'}}
    obs={x:{'kind':'merged' if x in ('a','b','c') else 'other'} for x in xs}
    # Constant operation and complete causal relation are saturated.
    op={(a,b):'d' for a in xs for b in xs}
    edges={(a,b) for a in xs for b in xs}
    r=audit_interface_stability(xs,parts,{'op':op},obs,['kind'],edges)
    assert r.stable
    assert r.classes['a']==r.classes['b']==r.classes['c']
    assert ('a','c') in r.emergent_merges


def test_transitive_closure_can_create_query_loss():
    xs=('a','b','c')
    parts={'ab':{'a':0,'b':0},'bc':{'b':1,'c':1}}
    obs={'a':{'source':'A'},'b':{'source':'A'},'c':{'source':'C'}}
    r=audit_interface_stability(xs,parts,{},obs,['source'],[])
    assert not r.query_preserved
    assert ('a','c') in r.emergent_merges


def test_transitive_closure_can_break_operation_congruence():
    xs=('a','b','c','x','y')
    parts={'ab':{'a':0,'b':0},'bc':{'b':1,'c':1}}
    obs={v:{'kind':'n'} for v in xs}
    op={('a','x'):'x',('c','x'):'y'}
    r=audit_interface_stability(xs,parts,{'op':op},obs,['kind'],[])
    assert not r.operation_compatible


def test_transitive_closure_can_break_causal_reachability():
    xs=('x','a','b','z')
    parts={'ab':{'a':0,'b':0}}
    obs={v:{'kind':'same' if v in ('a','b') else v} for v in xs}
    # x->a and b->z can be stitched by identifying a with b.
    edges={('x','a'),('b','z')}
    r=audit_interface_stability(xs,parts,{},obs,['kind'],edges)
    assert not r.causal_reachability_preserved


def test_rejects_partition_outside_carrier_and_incomplete_observations():
    with pytest.raises(ValueError):
        audit_interface_stability(('a',),{'bad':{'b':0}},{},{'a':{}},[],[])
    with pytest.raises(ValueError):
        audit_interface_stability(('a','b'),{}, {}, {'a':{}}, [], [])
