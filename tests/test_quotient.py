import pytest
from structa import audit_partial_operation, audit_provenance_quotient, quotient_commitment


def test_partial_operation_quotient_preserves_definedness_and_results():
    # Two copies of each Boolean value; operation is addition mod 2.
    xs=('0a','0b','1a','1b')
    cls={'0a':0,'0b':0,'1a':1,'1b':1}
    val={'0a':0,'0b':0,'1a':1,'1b':1}
    op={(a,b): next(x for x in xs if val[x] == (val[a]^val[b])) for a in xs for b in xs}
    r=audit_partial_operation(xs,cls,op)
    assert r.compatible and not r.definedness_violations and not r.result_violations


def test_partial_operation_detects_definedness_violation():
    xs=('a','a2','b'); cls={'a':0,'a2':0,'b':1}
    op={('a','b'):'b'} # same quotient inputs but undefined for ('a2','b')
    r=audit_partial_operation(xs,cls,op)
    assert not r.compatible and r.definedness_violations


def test_partial_operation_detects_result_class_violation():
    xs=('a','a2','b','x','y'); cls={'a':0,'a2':0,'b':1,'x':2,'y':3}
    op={('a','b'):'x',('a2','b'):'y'}
    r=audit_partial_operation(xs,cls,op)
    assert not r.compatible and r.result_violations


def test_provenance_query_and_causal_structure_preserved():
    xs=('a','a2','b','b2'); cls={'a':0,'a2':0,'b':1,'b2':1}
    obs={x:{'kind':'created' if cls[x]==0 else 'used'} for x in xs}
    edges={('a','b'),('a','b2'),('a2','b'),('a2','b2')}
    r=audit_provenance_quotient(xs,cls,obs,['kind'],edges)
    assert r.query_preserved and r.causal_relation_preserved


def test_provenance_query_loss_detected():
    xs=('a','a2'); cls={'a':0,'a2':0}
    obs={'a':{'source':'A'},'a2':{'source':'B'}}
    r=audit_provenance_quotient(xs,cls,obs,['source'],[])
    assert not r.query_preserved and r.query_violations


def test_causal_edge_loss_or_invention_detected():
    xs=('a','a2','b'); cls={'a':0,'a2':0,'b':1}
    obs={x:{'kind':'event'} for x in xs}
    r=audit_provenance_quotient(xs,cls,obs,['kind'],[('a','b')])
    assert not r.causal_relation_preserved and r.causal_violations


def test_quotient_commitment_deterministic():
    xs=('a','b'); cls={'a':0,'b':1}; op={('a','a'):'a'}
    oa=audit_partial_operation(xs,cls,op)
    pa=audit_provenance_quotient(xs,cls,{'a':{'k':1},'b':{'k':2}},['k'],[])
    c1=quotient_commitment(cls,['k'],oa,pa)
    c2=quotient_commitment(cls,['k'],oa,pa)
    assert c1==c2
