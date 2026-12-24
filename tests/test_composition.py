import pytest
from structa import audit_composition


def test_composition_preserves_local_and_cross_boundary_operations_and_causality():
    xs=('a0','a1','b0','b1')
    cls={'a0':'A','a1':'A','b0':'B','b1':'B'}
    obs={x:{'kind':'source' if cls[x]=='A' else 'sink'} for x in xs}
    # Total operation tables whose outputs depend only on quotient classes.
    op_a={(x,y):'a0' for x in xs for y in xs}
    op_b={(x,y):'b0' for x in xs for y in xs}
    cross={(x,y):('a0' if cls[x]=='A' else 'b0') for x in xs for y in xs}
    edges={(a,b) for a in ('a0','a1') for b in ('b0','b1')}
    r=audit_composition(xs,cls,{'A':op_a,'B':op_b},cross,obs,['kind'],edges,[])
    assert r.valid


def test_locally_valid_fragments_can_fail_after_cross_boundary_operation():
    xs=('a','a2','b','b2')
    cls={'a':0,'a2':0,'b':1,'b2':1}
    obs={x:{'kind':str(cls[x])} for x in xs}
    # Empty local partial operations are well-defined and congruent.
    # A cross-boundary operation defined for only one representative pair is not.
    cross={('a','b'):'a'}
    r=audit_composition(xs,cls,{'A':{},'B':{}},cross,obs,['kind'],[],[])
    assert r.local_operation_compatible
    assert not r.composed_operation_compatible


def test_quotient_can_stitch_spurious_causal_path_across_fragments():
    # m and n are merged. Original graph has x->m and n->z, but no x-to-z path.
    xs=('x','m','n','z')
    cls={'x':'x','m':'middle','n':'middle','z':'z'}
    obs={v:{'kind':'middle' if v in ('m','n') else v} for v in xs}
    edges={('x','m'),('n','z')}
    r=audit_composition(xs,cls,{}, {},obs,['kind'],edges,[])
    assert not r.direct_causality_preserved
    assert not r.causal_reachability_preserved
    assert r.reachability_violations


def test_query_distinctions_must_survive_composition():
    xs=('a','a2'); cls={'a':0,'a2':0}
    obs={'a':{'source':'one'},'a2':{'source':'two'}}
    r=audit_composition(xs,cls,{}, {},obs,['source'],[],[])
    assert not r.query_preserved

