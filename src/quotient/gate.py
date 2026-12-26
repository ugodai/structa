"""Finite-model audits for quotient compatibility and provenance preservation.

These are executable checks over an explicitly supplied finite carrier and
partial operation. They do not establish properties of an unbounded model.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Hashable, Iterable, Mapping

from ..dag.encoding import enc
from .relations import (
    EXHAUSTIVE_CARRIER,
    MAX_WITNESSES,
    edge_violations,
    groups,
    operation_violations,
)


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
    defined,results=operation_violations(xs,classes,operation)
    return QuotientAudit(not defined and not results,defined,results)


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
    qv=[]
    for members in groups(xs,classes).values():
        if len(members)<2: continue
        for field in q:
            if any(field not in observations[x] for x in members):
                raise ValueError(f'missing query field {field!r}')
    encoded={x:tuple(enc(observations[x][f]) if f in observations[x] else None for f in q) for x in xs}
    split=[m for m in groups(xs,classes).values() if len({encoded[x] for x in m})>1]
    if split and len(xs)<=EXHAUSTIVE_CARRIER:
        qv=[(a,b,field) for i,a in enumerate(xs) for b in xs[i+1:] if classes[a]==classes[b]
            for n,field in enumerate(q) if encoded[a][n]!=encoded[b][n]]
    else:
        for members in split[:MAX_WITNESSES]:
            a=members[0]; b=next(x for x in members if encoded[x]!=encoded[a])
            qv.append((a,b,q[next(n for n in range(len(q)) if encoded[a][n]!=encoded[b][n])]))
    cv=edge_violations(xs,classes,edges,'edge-presence changes within quotient classes')
    return ProvenanceQuotientAudit(not qv,not cv,tuple(qv),cv)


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
