"""Finite least operation-congruence closure above local interface equalities.

Query and causal contracts are hard admissibility checks: if the least closure
violates them, this implementation reports infeasibility rather than silently
adding arbitrary extra merges.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Any, Hashable, Iterable, Mapping
from .budget import Meter
from .gate import audit_partial_operation, audit_provenance_quotient
from .relations import (congruence_closure, merged_pairs, operation_violations,
    reachability_violations, is_acyclic, _successors, _components)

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
    """All (a, b) joined by a path of one or more edges."""
    successors=_successors(edges); reach=set()
    for a in successors:
        seen=set(); pending=list(successors[a])
        while pending:
            b=pending.pop()
            if b not in seen: seen.add(b); pending.extend(successors.get(b,()))
        reach.update((a,b) for b in seen)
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
    carrier_set=set(xs)
    seeds=[]
    for name, part in local_partitions.items():
        if not set(part).issubset(carrier_set): raise ValueError(f'partition {name!r} contains element outside carrier')
        first={}
        for x,label in part.items(): seeds.append((first.setdefault(label,x),x))
    for name, table in operation_tables.items():
        for (a,b),r in table.items():
            if a not in carrier_set or b not in carrier_set or (r is not None and r not in carrier_set):
                raise ValueError(f'operation {name!r} contains element outside carrier')
    mandatory=congruence_closure(xs,seeds,())
    classes=congruence_closure(xs,seeds,tuple(operation_tables.values()))
    all_merges=merged_pairs(xs,classes)
    extra=tuple(p for p in all_merges if mandatory[p[0]]!=mandatory[p[1]])
    # results of a closed equivalence agree, so only definedness can still fail
    named=[]; defv=[]; resv=[]
    for name,table in operation_tables.items():
        defined,results=operation_violations(xs,classes,table)
        named.extend((name,*v) for v in defined); defv.extend(defined); resv.extend(results)
    op_ok=not defv and not resv
    defv=tuple(named)+tuple(defv); resv=tuple(resv)
    edges=set(causal_edges)
    p=audit_provenance_quotient(xs,classes,observations,query_fields,edges)
    rv=reachability_violations(xs,classes,edges,'reachability changes under quotient')
    ids=tuple(dict.fromkeys(classes.values()))
    acyclic=is_acyclic(ids,{(classes[a],classes[b]) for a,b in edges})
    if causal_contract is CausalContract.STRICT:
        causal_ok=p.causal_relation_preserved and not rv
    else:
        causal_ok=acyclic
    feasible=op_ok and p.query_preserved and causal_ok
    return MinimalQuotientReport(classes,all_merges,extra,op_ok,p.query_preserved,
        p.causal_relation_preserved,not rv,feasible,p.query_violations,p.causal_violations,
        rv,defv,resv,causal_contract,acyclic)


def decide_minimal_quotient(carrier, local_partitions, operation_tables, observations,
                            query_fields, causal_edges, causal_contract=CausalContract.STRICT,
                            meter=None):
    """(classes, feasible) without the report's merge lists, which are quadratic
    in class size. Use this when only the verdict is needed. A Meter bounds the
    work and raises BudgetExceeded instead of answering."""
    meter=meter or Meter()
    meter.size(len(tuple(carrier)), len(operation_tables))
    contract=CausalContract(causal_contract); xs=tuple(carrier)
    seeds=[]
    for part in local_partitions.values():
        first={}
        for x,label in part.items(): seeds.append((first.setdefault(label,x),x))
    classes=congruence_closure(xs,seeds,tuple(operation_tables.values()),meter)
    edges=set(causal_edges)
    meter.charge('check: operations', sum(map(len,operation_tables.values())))
    meter.charge('check: queries and causality', len(xs)+len(edges))
    ok=all(not any(operation_violations(xs,classes,t)) for t in operation_tables.values())
    p=audit_provenance_quotient(xs,classes,observations,query_fields,edges)
    if contract is CausalContract.STRICT:
        causal_ok=p.causal_relation_preserved
    else:
        causal_ok=is_acyclic(tuple(dict.fromkeys(classes.values())),{(classes[a],classes[b]) for a,b in edges})
    return classes, ok and p.query_preserved and causal_ok
