"""Finite-model audits for quotient compatibility and provenance preservation.

These are executable checks over an explicitly supplied finite carrier and
partial operation. They do not establish properties of an unbounded model.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Hashable, Mapping, Iterable, Any
from ..dag.encoding import enc
import hashlib

@dataclass(frozen=True, slots=True)
class QuotientAudit:
    compatible: bool
    definedness_violations: tuple[tuple[Hashable, Hashable, Hashable, Hashable], ...]
    result_violations: tuple[tuple[Hashable, Hashable, Hashable, Hashable], ...]

@dataclass(frozen=True, slots=True)
class ProvenanceQuotientAudit:
    query_preserved: bool
    causal_relation_preserved: bool
    query_violations: tuple[tuple[Hashable, Hashable, str], ...]
    causal_violations: tuple[tuple[Hashable, Hashable, Hashable, Hashable, str], ...]


def audit_partial_operation(carrier: Iterable[Hashable], classes: Mapping[Hashable, Hashable],
                            operation: Mapping[tuple[Hashable, Hashable], Hashable | None]) -> QuotientAudit:
    """Check that an equivalence partition is a congruence for a partial binary op.

    `None` denotes undefinedness. Missing table entries are treated as undefined.
    The supplied `classes` mapping assigns each carrier element its quotient class.
    """
    xs=tuple(carrier)
    if len(set(xs)) != len(xs): raise ValueError('carrier elements must be unique')
    if set(classes) != set(xs): raise ValueError('classes must label every carrier element exactly once')
    for (a,b),r in operation.items():
        if a not in classes or b not in classes or (r is not None and r not in classes):
            raise ValueError('operation table contains element outside carrier')
    defined=[]; results=[]
    for a in xs:
        for ap in xs:
            if classes[a] != classes[ap]: continue
            for b in xs:
                for bp in xs:
                    if classes[b] != classes[bp]: continue
                    r=operation.get((a,b)); rp=operation.get((ap,bp))
                    if (r is None) != (rp is None):
                        defined.append((a,b,ap,bp))
                    elif r is not None and classes[r] != classes[rp]:
                        results.append((a,b,ap,bp))
    return QuotientAudit(not defined and not results,tuple(defined),tuple(results))


def audit_provenance_quotient(carrier: Iterable[Hashable], classes: Mapping[Hashable, Hashable],
                              observations: Mapping[Hashable, Mapping[str, Any]],
                              query_fields: Iterable[str],
                              causal_edges: Iterable[tuple[Hashable, Hashable]]) -> ProvenanceQuotientAudit:
    """Check query-field and causal-edge preservation under node quotienting.

    Query fields must be constant within each quotient class. For causal edges,
    the relation must be saturated: equivalent endpoint substitutions cannot
    change whether an edge exists. This prevents quotienting from inventing or
    erasing a causal edge for the declared finite carrier.
    """
    xs=tuple(carrier); q=tuple(dict.fromkeys(query_fields)); edges=set(causal_edges)
    if set(classes) != set(xs) or set(observations) != set(xs):
        raise ValueError('classes and observations must cover the carrier exactly')
    for a,b in edges:
        if a not in classes or b not in classes: raise ValueError('causal edge outside carrier')
    qv=[]; cv=[]
    for i,a in enumerate(xs):
        for b in xs[i+1:]:
            if classes[a] != classes[b]: continue
            for field in q:
                if field not in observations[a] or field not in observations[b]:
                    raise ValueError(f'missing query field {field!r}')
                if enc(observations[a][field]) != enc(observations[b][field]):
                    qv.append((a,b,field))
    for a in xs:
        for ap in xs:
            if classes[a] != classes[ap]: continue
            for b in xs:
                for bp in xs:
                    if classes[b] != classes[bp]: continue
                    if ((a,b) in edges) != ((ap,bp) in edges):
                        cv.append((a,b,ap,bp,'edge-presence changes within quotient classes'))
    return ProvenanceQuotientAudit(not qv,not cv,tuple(qv),tuple(cv))


def quotient_commitment(classes: Mapping[Hashable, Hashable], query_fields: Iterable[str],
                        operation_audit: QuotientAudit,
                        provenance_audit: ProvenanceQuotientAudit) -> str:
    """Commit to a finite audit result; not a proof beyond its supplied model."""
    payload={
        'classes': sorted([[str(k),str(v)] for k,v in classes.items()]),
        'query_fields': list(query_fields),
        'operation_compatible': operation_audit.compatible,
        'definedness_violations': [list(map(str,x)) for x in operation_audit.definedness_violations],
        'result_violations': [list(map(str,x)) for x in operation_audit.result_violations],
        'query_preserved': provenance_audit.query_preserved,
        'causal_relation_preserved': provenance_audit.causal_relation_preserved,
    }
    return hashlib.sha256(b'STRUCTA-QUOTIENT-AUDIT-v1\0'+enc(payload)).hexdigest()
