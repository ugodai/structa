import pytest
from structa import audit_minimal_quotient


def test_least_operation_congruence_closure_adds_only_forced_output_merges():
    xs=('a','a2','b','b2','r','r2')
    parts={'interface':{'a':0,'a2':0,'b':1,'b2':1}}
    # (a,b) and (a2,b2) are equivalent inputs, so their outputs must merge.
    op={(a,b):('r2' if (a,b)==('a2','b2') else 'r') for a in xs for b in xs}
    obs={x:{'kind':'same'} for x in xs}
    edges={(x,y) for x in xs for y in xs}
    report=audit_minimal_quotient(xs,parts,{'compose':op},obs,['kind'],edges)
    assert report.feasible
    assert report.classes['r']==report.classes['r2']
    assert ('r','r2') in report.operation_closure_merges


def test_fixed_point_propagates_merges_through_multiple_operation_layers():
    xs=('a','a2','r','r2','s','s2')
    parts={'interface':{'a':0,'a2':0}}
    op1={(a,b):('r2' if (a,b)==('a2','a2') else 'r') for a in xs for b in xs}
    op2={(a,b):('s2' if (a,b)==('r2','r2') else 's') for a in xs for b in xs}
    obs={x:{'k':'v'} for x in xs}
    edges={(x,y) for x in xs for y in xs}
    report=audit_minimal_quotient(xs,parts,{'first':op1,'second':op2},obs,['k'],edges)
    assert report.feasible
    assert report.classes['r']==report.classes['r2']
    assert report.classes['s']==report.classes['s2']


def test_query_conflict_makes_least_candidate_inadmissible():
    xs=('a','b'); parts={'p':{'a':0,'b':0}}
    obs={'a':{'source':'A'},'b':{'source':'B'}}
    r=audit_minimal_quotient(xs,parts,{},obs,['source'],[])
    assert not r.feasible and not r.query_preserved


def test_partial_definedness_conflict_is_reported_not_hidden():
    xs=('a','a2','b','b2','r')
    parts={'p':{'a':0,'a2':0,'b':1,'b2':1}}
    op={('a','b'):'r'}
    obs={x:{'k':'v'} for x in xs}
    r=audit_minimal_quotient(xs,parts,{'partial':op},obs,['k'],[])
    assert not r.feasible and not r.operation_compatible
    assert r.definedness_violations


def test_causal_contract_is_a_hard_admissibility_check():
    xs=('x','a','b','z'); parts={'p':{'a':0,'b':0}}
    obs={x:{'k':'same' if x in ('a','b') else x} for x in xs}
    r=audit_minimal_quotient(xs,parts,{},obs,['k'],{('x','a'),('b','z')})
    assert not r.feasible and not r.causal_reachability_preserved


def test_rejects_unknown_partition_members():
    with pytest.raises(ValueError):
        audit_minimal_quotient(('a',),{'bad':{'b':0}},{},{'a':{}},[],[])
