"""Persistent append-only MGQ engine with incremental congruence closure.

The closure and its use lists persist across revisions. A full snapshot audit remains
available as a correctness oracle for this finite reference implementation.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Hashable, Mapping, Iterable
from .minimal_quotient import MinimalQuotientReport, audit_minimal_quotient, _reachability
from .incremental_reachability import IncrementalReachability
from .closure import CongruenceClosure
from ..dag.commitment import mgq_commitment
from .quotient_dynamics import QuotientDynamics, StructuralChange

@dataclass(frozen=True, slots=True)
class IncrementalUpdate:
    revision: int
    report: MinimalQuotientReport
    new_nodes: tuple[Hashable, ...]
    new_merges: tuple[tuple[Hashable, Hashable], ...]
    removed_merges: tuple[tuple[Hashable, Hashable], ...]
    commitment_changed: bool
    inspected_operation_rows: int = 0
    inserted_causal_edges: int = 0
    changed_causal_rows: int = 0
    commitment: str = ""
    structural_change: StructuralChange | None = None

class IncrementalMGQ:
    """Persistent congruence closure with append-only inputs; audits each
    revision against the batch oracle."""
    def __init__(self):
        self._nodes=[]
        self._partitions={}; self._operations={}; self._observations={}
        self._queries=(); self._edges=set(); self._revision=0
        self._report=None; self._commitment=None
        self._closure=CongruenceClosure(); self._first_of_label={}
        self._reachability=IncrementalReachability()
        self._reachability_edges=set()
        self.dynamics=QuotientDynamics()

    @property
    def revision(self): return self._revision
    @property
    def report(self): return self._report

    def _find(self, x):
        return self._closure.find(x)

    def apply(self, *, nodes: Iterable[Hashable]=(),
              local_partitions: Mapping[str,Mapping[Hashable,Hashable]]|None=None,
              operation_tables: Mapping[str,Mapping[tuple[Hashable,Hashable],Hashable|None]]|None=None,
              observations: Mapping[Hashable,Mapping[str,Any]]|None=None,
              query_fields: Iterable[str]|None=None,
              causal_edges: Iterable[tuple[Hashable,Hashable]]=()) -> IncrementalUpdate:
        # Stage every input first. No mutation is committed until validation and oracle audit pass.
        batch=tuple(nodes)
        if len(set(batch))!=len(batch) or set(batch)&set(self._nodes):
            raise ValueError('updates may only append unique, previously unseen nodes')
        all_nodes=self._nodes+list(batch); carrier=set(all_nodes)
        parts={k:dict(v) for k,v in self._partitions.items()}
        ops={k:dict(v) for k,v in self._operations.items()}
        obs=dict(self._observations); obs.update(observations or {})
        q=self._queries if query_fields is None else tuple(query_fields)
        if self._queries and q!=self._queries: raise ValueError('query field contract is immutable after initialization')
        for name,part in (local_partitions or {}).items():
            if set(parts.get(name,{})) & set(part): raise ValueError('partition update repeats elements')
            parts.setdefault(name,{}).update(part)
        for name,table in (operation_tables or {}).items():
            if set(ops.get(name,{})) & set(table): raise ValueError('operation update repeats input pairs')
            ops.setdefault(name,{}).update(table)
        edges=self._edges|set(causal_edges)
        if not all_nodes: raise ValueError('at least one node is required')
        if set(obs)!=carrier: raise ValueError('observations must cover exactly the accumulated carrier')
        for name,part in parts.items():
            if not set(part)<=carrier: raise ValueError(f'partition {name!r} contains element outside carrier')
        for name,table in ops.items():
            for (a,b),r in table.items():
                if a not in carrier or b not in carrier or (r is not None and r not in carrier):
                    raise ValueError(f'operation {name!r} contains element outside carrier')
        if any(a not in carrier or b not in carrier for a,b in edges):
            raise ValueError('causal edge contains element outside carrier')
        # Oracle computes canonical semantics; it also validates all contract constraints.
        report=audit_minimal_quotient(all_nodes,parts,ops,obs,q,edges)
        # Commit staged data and extend the persistent closure with the new facts only.
        old_merges=set(self._report.generated_merges) if self._report else set()
        self._nodes=all_nodes; self._partitions=parts; self._operations=ops
        self._observations=obs; self._queries=q; self._edges=edges
        for x in batch: self._closure.add(x)
        for name,part in (local_partitions or {}).items():
            for x,label in part.items():
                self._closure.identify(self._first_of_label.setdefault((name,label),x),x)
        for name,table in (operation_tables or {}).items():
            for (a,b),result in table.items(): self._closure.add_row(name,a,b,result)
        hashed=self._closure.rows_hashed
        self._closure.close()
        inspected=self._closure.rows_hashed-hashed
        # Incremental causal closure is maintained separately from quotient DSU.
        # The full audit remains the independent admissibility oracle.
        self._reachability.add_nodes(batch)
        causal_delta=edges-self._reachability_edges
        reach_stats=self._reachability.add_edges(causal_delta)
        expected_reach=_reachability(all_nodes,edges)
        if self._reachability.pairs()!=expected_reach:
            raise AssertionError('incremental causal reachability diverged from full closure')
        self._reachability_edges=set(edges)
        # Assert persistent DSU and independent full recomputation agree.
        pairs={(self._find(a),report.classes[a]) for a in all_nodes}
        if not len(pairs)==len({r for r,_ in pairs})==len({c for _,c in pairs}):
            raise AssertionError('persistent DSU diverged from full MGQ oracle')
        merges=set(report.generated_merges)
        removed=tuple(sorted(old_merges-merges,key=repr))
        added=tuple(sorted(merges-old_merges,key=repr))
        # Canonical versioned binary commitment; no runtime repr/pickle encoding.
        class_groups={}
        for x,cid in report.classes.items(): class_groups.setdefault(cid,[]).append(x)
        commitment=mgq_commitment(
            classes=class_groups.values(), causal_edges=edges, query_fields=q,
            operations=ops, observations=obs, partitions=parts)
        changed=commitment!=self._commitment
        next_revision=self._revision+1
        structural_change=self.dynamics.observe(next_revision,report,commitment,batch)
        self._revision=next_revision; self._report=report; self._commitment=commitment
        return IncrementalUpdate(self._revision,report,batch,added,removed,changed,inspected,
                                 reach_stats.inserted_edges,reach_stats.changed_rows,commitment,
                                 structural_change)
