"""Interface-generated equivalence closure and stability audits (finite models)."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Hashable, Iterable, Mapping
from .gate import audit_partial_operation, audit_provenance_quotient

@dataclass(frozen=True, slots=True)
class InterfaceStabilityReport:
    classes: Mapping[Hashable, int]
    generated_merges: tuple[tuple[Hashable, Hashable], ...]
    emergent_merges: tuple[tuple[Hashable, Hashable], ...]
    operation_compatible: bool
    query_preserved: bool
    direct_causality_preserved: bool
    causal_reachability_preserved: bool
    operation_violations: tuple[Any, ...]
    query_violations: tuple[Any, ...]
    direct_causal_violations: tuple[Any, ...]
    reachability_violations: tuple[Any, ...]

    @property
    def stable(self) -> bool:
        return (self.operation_compatible and self.query_preserved
                and self.direct_causality_preserved and self.causal_reachability_preserved)


def _closure(carrier, local_partitions):
    parent={x:x for x in carrier}
    def find(x):
        while parent[x] != x:
            parent[x]=parent[parent[x]]; x=parent[x]
        return x
    def union(a,b):
        ra,rb=find(a),find(b)
        if ra != rb:
            # Stable representative choice follows carrier order.
            if order[ra] > order[rb]: ra,rb=rb,ra
            parent[rb]=ra
    order={x:i for i,x in enumerate(carrier)}
    direct=set()
    for name, labels in local_partitions.items():
        if not labels: continue
        if not set(labels).issubset(parent):
            raise ValueError(f'partition {name!r} contains an element outside carrier')
        groups={}
        for x,label in labels.items(): groups.setdefault(label,[]).append(x)
        for members in groups.values():
            for x in members[1:]:
                direct.add(tuple(sorted((members[0],x),key=order.__getitem__)))
                union(members[0],x)
    roots={x:find(x) for x in carrier}
    root_ids={r:i for i,r in enumerate(dict.fromkeys(roots.values()))}
    classes={x:root_ids[roots[x]] for x in carrier}
    generated=[]; emergent=[]
    xs=tuple(carrier)
    for i,a in enumerate(xs):
        for b in xs[i+1:]:
            if classes[a] == classes[b]:
                pair=(a,b); generated.append(pair)
                # Emergent if no single local partition identified this pair.
                if not any(a in p and b in p and p[a] == p[b] for p in local_partitions.values()):
                    emergent.append(pair)
    return classes,tuple(generated),tuple(emergent)


def _reachability(carrier, edges):
    reach=set(edges)
    changed=True
    while changed:
        added={(a,d) for a,b in reach for c,d in reach if b==c}-reach
        changed=bool(added); reach |= added
    return reach


def audit_interface_stability(
    carrier: Iterable[Hashable],
    local_partitions: Mapping[str, Mapping[Hashable, Hashable]],
    operation_tables: Mapping[str, Mapping[tuple[Hashable, Hashable], Hashable | None]],
    observations: Mapping[Hashable, Mapping[str, Any]],
    query_fields: Iterable[str],
    causal_edges: Iterable[tuple[Hashable, Hashable]],
) -> InterfaceStabilityReport:
    """Generate the least equivalence containing all local partitions, then audit it.

    The closure uses the local partitions only: merges that operations would force
    are reported as violations, not added. ``stable`` is therefore stronger than
    admissibility of the operational closure in ``audit_minimal_quotient``.
    Each operation table is an independent operation signature. Causal edges are
    checked both as a direct relation and via transitive reachability. All claims
    are relative to the explicitly supplied finite carrier and contracts.
    """
    xs=tuple(carrier)
    if len(set(xs)) != len(xs): raise ValueError('carrier elements must be unique')
    if set(observations) != set(xs): raise ValueError('observations must cover carrier')
    classes,merges,emergent=_closure(xs,local_partitions)
    op_viol=[]
    for name,table in operation_tables.items():
        r=audit_partial_operation(xs,classes,table)
        if not r.compatible:
            op_viol.extend((name,'definedness',v) for v in r.definedness_violations)
            op_viol.extend((name,'result',v) for v in r.result_violations)
    edges=set(causal_edges)
    p=audit_provenance_quotient(xs,classes,observations,query_fields,edges)
    reach=_reachability(xs,edges); rv=[]
    for a in xs:
        for ap in xs:
            if classes[a] != classes[ap]: continue
            for b in xs:
                for bp in xs:
                    if classes[b] == classes[bp] and ((a,b) in reach) != ((ap,bp) in reach):
                        rv.append((a,b,ap,bp,'reachability changes under interface closure'))
    return InterfaceStabilityReport(classes,merges,emergent,not op_viol,
        p.query_preserved,p.causal_relation_preserved,not rv,tuple(op_viol),
        p.query_violations,p.causal_violations,tuple(rv))
