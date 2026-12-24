"""Finite least operation-congruence closure above local interface equalities.

Query and causal contracts are hard admissibility checks: if the least closure
violates them, this implementation reports infeasibility rather than silently
adding arbitrary extra merges.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Any, Hashable, Iterable, Mapping
from .quotient import audit_partial_operation, audit_provenance_quotient

class CausalContract(str, Enum):
    """STRICT: class members must have identical edges and reachability.
    EXISTENTIAL: a class edge exists if any member edge does; the class graph must
    stay acyclic, but it may contain paths no concrete members have."""
    STRICT = 'strict'
    EXISTENTIAL = 'existential'

@dataclass(frozen=True, slots=True)
class MinimalQuotientReport:
    classes: Mapping[Hashable, int]
    generated_merges: tuple[tuple[Hashable, Hashable], ...]
    operation_closure_merges: tuple[tuple[Hashable, Hashable], ...]
    operation_compatible: bool
    query_preserved: bool
    direct_causality_preserved: bool
    causal_reachability_preserved: bool
    feasible: bool
    query_violations: tuple[Any, ...]
    causal_violations: tuple[Any, ...]
    reachability_violations: tuple[Any, ...]
    definedness_violations: tuple[Any, ...]
    result_violations: tuple[Any, ...]
    causal_contract: CausalContract = CausalContract.STRICT
    class_graph_acyclic: bool = True


def _reachability(xs, edges):
    reach=set(edges)
    changed=True
    while changed:
        added={(a,d) for a,b in reach for c,d in reach if b==c}-reach
        changed=bool(added); reach |= added
    return reach


def audit_minimal_quotient(
    carrier: Iterable[Hashable],
    local_partitions: Mapping[str, Mapping[Hashable, Hashable]],
    operation_tables: Mapping[str, Mapping[tuple[Hashable, Hashable], Hashable | None]],
    observations: Mapping[Hashable, Mapping[str, Any]],
    query_fields: Iterable[str],
    causal_edges: Iterable[tuple[Hashable, Hashable]],
    causal_contract: CausalContract = CausalContract.STRICT,
) -> MinimalQuotientReport:
    """Compute least equivalence closure forced by local merges and operation outputs.

    Partial-operation definedness mismatches are hard conflicts. For each pair of
    equivalent input pairs where both operation results are defined, their outputs
    are merged. Iterate to a fixed point across all operation signatures. Then
    check query-field constancy, direct-edge saturation, and reachability saturation.
    """
    causal_contract=CausalContract(causal_contract)
    xs=tuple(carrier)
    if len(set(xs)) != len(xs): raise ValueError('carrier elements must be unique')
    if set(observations) != set(xs): raise ValueError('observations must cover carrier')
    order={x:i for i,x in enumerate(xs)}; parent={x:x for x in xs}
    def find(x):
        while parent[x] != x:
            parent[x]=parent[parent[x]]; x=parent[x]
        return x
    def union(a,b):
        ra,rb=find(a),find(b)
        if ra==rb: return False
        if order[ra] > order[rb]: ra,rb=rb,ra
        parent[rb]=ra; return True
    for name, part in local_partitions.items():
        if not set(part).issubset(parent): raise ValueError(f'partition {name!r} contains element outside carrier')
        groups={}
        for x,label in part.items(): groups.setdefault(label,[]).append(x)
        for members in groups.values():
            for x in members[1:]: union(members[0],x)
    mandatory={x:find(x) for x in xs}
    mandatory_pairs=tuple((a,b) for i,a in enumerate(xs) for b in xs[i+1:] if mandatory[a]==mandatory[b])
    definedness=[]
    changed=True
    while changed:
        changed=False
        classes={x:find(x) for x in xs}
        for name, table in operation_tables.items():
            # Validate all table keys/results and distinguish undefined from absent.
            for (a,b),r in table.items():
                if a not in parent or b not in parent or (r is not None and r not in parent):
                    raise ValueError(f'operation {name!r} contains element outside carrier')
            for a in xs:
                for ap in xs:
                    if classes[a] != classes[ap]: continue
                    for b in xs:
                        for bp in xs:
                            if classes[b] != classes[bp]: continue
                            r=table.get((a,b)); rp=table.get((ap,bp))
                            if (r is None) != (rp is None):
                                definedness.append((name,a,b,ap,bp))
                            elif r is not None and find(r) != find(rp):
                                changed |= union(r,rp)
    # Rebuild stable compact class labels in carrier order.
    root_ids={}; classes={}
    for x in xs:
        root=find(x)
        if root not in root_ids: root_ids[root]=len(root_ids)
        classes[x]=root_ids[root]
    all_merges=tuple((a,b) for i,a in enumerate(xs) for b in xs[i+1:] if classes[a]==classes[b])
    extra=tuple(p for p in all_merges if p not in set(mandatory_pairs))
    op_reports=[audit_partial_operation(xs,classes,t) for t in operation_tables.values()]
    op_ok=not definedness and all(r.compatible for r in op_reports)
    # Flatten final audit evidence.
    defv=tuple(definedness)+tuple(v for r in op_reports for v in r.definedness_violations)
    resv=tuple(v for r in op_reports for v in r.result_violations)
    edges=set(causal_edges)
    p=audit_provenance_quotient(xs,classes,observations,query_fields,edges)
    reach=_reachability(xs,edges); rv=[]
    for a in xs:
        for ap in xs:
            if classes[a]!=classes[ap]: continue
            for b in xs:
                for bp in xs:
                    if classes[b]==classes[bp] and ((a,b) in reach)!=((ap,bp) in reach):
                        rv.append((a,b,ap,bp,'reachability changes under quotient'))
    class_reach=_reachability(classes, {(classes[a],classes[b]) for a,b in edges})
    acyclic=not any(a==b for a,b in class_reach)
    if causal_contract is CausalContract.STRICT:
        causal_ok=p.causal_relation_preserved and not rv
    else:
        causal_ok=acyclic
    feasible=op_ok and p.query_preserved and causal_ok
    return MinimalQuotientReport(classes,all_merges,extra,op_ok,p.query_preserved,
        p.causal_relation_preserved,not rv,feasible,p.query_violations,p.causal_violations,
        tuple(rv),defv,resv,causal_contract,acyclic)
