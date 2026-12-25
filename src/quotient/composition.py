"""Finite-model composition audits for quotient-compatible provenance.

The checker distinguishes local fragment validity from validity after adding
cross-fragment operations and causal links. It is a finite executable audit,
not a universal result for arbitrary distributed systems.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Hashable, Iterable, Mapping
from .gate import audit_partial_operation, audit_provenance_quotient

@dataclass(frozen=True, slots=True)
class CompositionAudit:
    local_operation_compatible: bool
    composed_operation_compatible: bool
    query_preserved: bool
    direct_causality_preserved: bool
    causal_reachability_preserved: bool
    local_violations: tuple[str, ...]
    composed_definedness_violations: tuple[Any, ...]
    composed_result_violations: tuple[Any, ...]
    query_violations: tuple[Any, ...]
    direct_causal_violations: tuple[Any, ...]
    reachability_violations: tuple[Any, ...]

    @property
    def valid(self) -> bool:
        return (self.local_operation_compatible and self.composed_operation_compatible
                and self.query_preserved and self.direct_causality_preserved
                and self.causal_reachability_preserved)


def _reachability(carrier: tuple[Hashable, ...], edges: set[tuple[Hashable, Hashable]]):
    reach = {(a,b) for a,b in edges}
    changed = True
    while changed:
        changed = False
        add = {(a,d) for a,b in reach for c,d in reach if b == c} - reach
        if add:
            reach |= add; changed = True
    return reach


def audit_composition(
    carrier: Iterable[Hashable],
    classes: Mapping[Hashable, Hashable],
    local_operations: Mapping[str, Mapping[tuple[Hashable, Hashable], Hashable | None]],
    cross_boundary_operations: Mapping[tuple[Hashable, Hashable], Hashable | None],
    observations: Mapping[Hashable, Mapping[str, Any]],
    query_fields: Iterable[str],
    local_causal_edges: Iterable[tuple[Hashable, Hashable]],
    cross_boundary_causal_edges: Iterable[tuple[Hashable, Hashable]],
) -> CompositionAudit:
    """Audit fragments and their composition over one explicitly shared carrier.

    Every table, including the cross-boundary one, is a separate operation and
    must be a congruence on the shared carrier. Tables are never merged, so two
    of them may give different results for the same pair without conflict.
    ``composed_operation_compatible`` refers to the cross-boundary table alone.
    Causality is checked both as a direct edge relation and as transitive reachability;
    the latter catches paths spuriously stitched together by quotient classes.
    """
    xs = tuple(carrier)
    if len(set(xs)) != len(xs): raise ValueError('carrier elements must be unique')
    if set(classes) != set(xs): raise ValueError('classes must cover carrier')
    if set(observations) != set(xs): raise ValueError('observations must cover carrier')
    local_errors=[]
    for name, table in local_operations.items():
        report=audit_partial_operation(xs, classes, table)
        if not report.compatible: local_errors.append(name)
    # The cross-boundary operation is checked over the whole composed carrier.
    composed=audit_partial_operation(xs, classes, cross_boundary_operations)

    local_edges=set(local_causal_edges); cross_edges=set(cross_boundary_causal_edges)
    all_edges=local_edges | cross_edges
    direct=audit_provenance_quotient(xs, classes, observations, query_fields, all_edges)

    # Compare reachability for every pair of representatives in equivalent
    # endpoint classes. A quotient may stitch two paths at a merged class.
    reach=_reachability(xs, all_edges)
    reach_violations=[]
    for a in xs:
        for ap in xs:
            if classes[a] != classes[ap]: continue
            for b in xs:
                for bp in xs:
                    if classes[b] == classes[bp] and ((a,b) in reach) != ((ap,bp) in reach):
                        reach_violations.append((a,b,ap,bp,'causal reachability changes within quotient classes'))
    return CompositionAudit(
        not local_errors, composed.compatible, direct.query_preserved,
        direct.causal_relation_preserved, not reach_violations, tuple(local_errors),
        composed.definedness_violations, composed.result_violations,
        direct.query_violations, direct.causal_violations, tuple(reach_violations))
