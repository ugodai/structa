"""Audit quotient-gate's rho_k with StructA's congruence checker.

Optional: needs quotient-gate installed next to StructA
    pip install git+https://github.com/ugodai/quotient-gate.git
A finite sample of 72 states at k=1: evidence for these states, not a proof.
"""
import hashlib, itertools
from qk_rag_integrity import *
from structa import audit_partial_operation
K=1
dg=Origin.atom('seed').digest
def states():
    for s,c,d,o,sk in itertools.product('SKO',(False,True),(0,1,3),(None,Origin(dg,1,('a',))),(False,True)):
        yield ProvenanceNode('n','t',K,s,Invariant(c,d,NormalForm(o,MidFlags(has_sk_copy=sk))),hashlib.sha256(b'x').hexdigest(),('source',))
xs=list(states())
full=compute_rho_k_hash
def no_collapse(n):  # deliberately too coarse: forget has_collapse
    i=n.invariant
    return (n.sigma,min(i.d_kappa_raw,K),i.nf.origin_pol,i.nf.mid_flags,i.nf.last_pol)
UN=('COLLAPSE_K','LIFT_KAPPA_S'); BIN=('COPY_GEN','SUBJECTIVIZE','OBJECTIFY','COMPOSE_OO','REACT_KAPPA')
for label,rho in (('rho_k',full),('without has_collapse',no_collapse)):
    for op in UN+BIN:
        carrier=list(range(len(xs)))+['unit']; cls={i:('in',rho(x)) for i,x in enumerate(xs)}; cls['unit']='unit'; table={}
        for i,a in enumerate(xs):
            for j,p in ([('unit',None)] if op in UN else enumerate(xs)):
                d=validate_and_apply_transition(TransitionRequest('t',K,op,a,p),'out')
                if d.output_node is None: continue
                key=('out',rho(d.output_node))
                if key not in cls: cls[key]=key; carrier.append(key)
                table[(i,j)]=key
        r=audit_partial_operation(carrier,cls,table)
        print(f'{label:22} {op:13} inputs={len(xs)} rows={len(table):5} congruence={r.compatible} definedness={len(r.definedness_violations)} result={len(r.result_violations)}')
