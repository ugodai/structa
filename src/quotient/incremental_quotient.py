"""Persistent append-only MGQ engine with incremental congruence closure.

The closure and its use lists persist across revisions. A full snapshot audit remains
available as a correctness oracle for this finite reference implementation.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Hashable, Iterable, Mapping

from ..dag.commitment import mgq_commitment
from .closure import CongruenceClosure
from .incremental_reachability import IncrementalReachability
from .minimal_quotient import (
    CausalContract,
    MinimalQuotientReport,
    _reachability,
    audit_minimal_quotient,
)
from .quotient_dynamics import QuotientDynamics, StructuralChange


class RevisionConflict(RuntimeError):
    """A compare-and-set update was based on a stale revision."""
    def __init__(self, expected: int, actual: int):
        self.expected=expected
        self.actual=actual
        super().__init__(f'revision conflict: expected {expected}, current {actual}')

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
    """Persistent congruence closure with transactional revisions.

    Updates are append-only by default. Explicit retractions and rollback are
    supported as new revisions, never as silent mutation.
    """
    def __init__(self):
        self._nodes=[]
        self._partitions={}; self._operations={}; self._observations={}
        self._queries=(); self._edges=set(); self._revision=0
        self._report=None; self._commitment=None
        self._closure=CongruenceClosure(); self._first_of_label={}
        self._reachability=IncrementalReachability()
        self._reachability_edges=set()
        self.dynamics=QuotientDynamics()
        self._lock=threading.RLock()
        self._state_snapshots={}
        self._history={}
        self._remember_state(0)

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
              causal_edges: Iterable[tuple[Hashable,Hashable]]=(),
              retract_nodes: Iterable[Hashable]=(),
              retract_local_partitions: Mapping[str,Iterable[Hashable]]|None=None,
              retract_operation_tables: Mapping[str,Iterable[tuple[Hashable,Hashable]]]|None=None,
              retract_observations: Iterable[Hashable]=(),
              retract_causal_edges: Iterable[tuple[Hashable,Hashable]]=(),
              expected_revision: int|None=None) -> IncrementalUpdate:
        with self._lock:
            return self._apply_locked(
                nodes=nodes, local_partitions=local_partitions,
                operation_tables=operation_tables, observations=observations,
                query_fields=query_fields, causal_edges=causal_edges,
                retract_nodes=retract_nodes,
                retract_local_partitions=retract_local_partitions,
                retract_operation_tables=retract_operation_tables,
                retract_observations=retract_observations,
                retract_causal_edges=retract_causal_edges,
                expected_revision=expected_revision)

    def _apply_locked(self, **kwargs) -> IncrementalUpdate:
        nodes=kwargs['nodes']; local_partitions=kwargs['local_partitions']
        operation_tables=kwargs['operation_tables']; observations=kwargs['observations']
        query_fields=kwargs['query_fields']; causal_edges=kwargs['causal_edges']
        retract_nodes=kwargs['retract_nodes']
        retract_local_partitions=kwargs['retract_local_partitions']
        retract_operation_tables=kwargs['retract_operation_tables']
        retract_observations=kwargs['retract_observations']
        retract_causal_edges=kwargs['retract_causal_edges']
        expected_revision=kwargs['expected_revision']
        if expected_revision is not None and expected_revision!=self._revision:
            raise RevisionConflict(expected_revision,self._revision)
        # Stage every input first. No mutation is committed until validation and oracle audit pass.
        batch=tuple(nodes)
        if len(set(batch))!=len(batch) or set(batch)&set(self._nodes):
            raise ValueError('updates may only append unique, previously unseen nodes')
        retracted_nodes=set(retract_nodes)
        unknown=retracted_nodes-set(self._nodes)
        if unknown: raise ValueError(f'cannot retract unknown nodes: {sorted(unknown,key=repr)}')
        all_nodes=list(self._nodes)+list(batch)
        all_nodes=[x for x in all_nodes if x not in retracted_nodes]
        if batch and retracted_nodes & set(batch):
            raise ValueError('a node cannot be appended and retracted in the same revision')
        all_nodes=list(dict.fromkeys(all_nodes))
        carrier=set(all_nodes)
        parts={k:dict(v) for k,v in self._partitions.items()}
        ops={k:dict(v) for k,v in self._operations.items()}
        obs=dict(self._observations); obs.update(observations or {})
        q=self._queries if query_fields is None else tuple(query_fields)
        if self._queries and q!=self._queries: raise ValueError('query field contract is immutable after initialization')
        for node in retracted_nodes:
            obs.pop(node,None)
            for name in tuple(parts):
                parts[name].pop(node,None)
                if not parts[name]: parts.pop(name,None)
            for name in tuple(ops):
                ops[name]={key:value for key,value in ops[name].items()
                           if node not in key and value != node}
                if not ops[name]: ops.pop(name,None)
        for name,part in (local_partitions or {}).items():
            if set(parts.get(name,{})) & set(part): raise ValueError('partition update repeats elements')
            parts.setdefault(name,{}).update(part)
        for name,table in (operation_tables or {}).items():
            if set(ops.get(name,{})) & set(table): raise ValueError('operation update repeats input pairs')
            ops.setdefault(name,{}).update(table)
        for node in retract_observations:
            if node not in obs: raise ValueError(f'observation not present: {node!r}')
            obs.pop(node)
        for name,nodes_to_remove in (retract_local_partitions or {}).items():
            if name not in parts: raise ValueError(f'partition not present: {name!r}')
            for node in nodes_to_remove:
                if node not in parts[name]: raise ValueError(f'partition entry not present: {name!r}/{node!r}')
                parts[name].pop(node)
            if not parts[name]: parts.pop(name)
        for name,pairs in (retract_operation_tables or {}).items():
            if name not in ops: raise ValueError(f'operation not present: {name!r}')
            for pair in pairs:
                if pair not in ops[name]: raise ValueError(f'operation row not present: {name!r}/{pair!r}')
                ops[name].pop(pair)
            if not ops[name]: ops.pop(name)
        edges=(self._edges|set(causal_edges))-set(retract_causal_edges)
        for edge in retract_causal_edges:
            if edge not in self._edges: raise ValueError(f'causal edge not present: {edge!r}')
        if not all_nodes:
            if obs or parts or ops or edges: raise ValueError('nonempty state cannot remain after retracting every node')
            if q and observations: raise ValueError('observations cannot be added to an empty carrier')
            report=None
            self._nodes=[]; self._partitions=parts; self._operations=ops
            self._observations=obs; self._queries=q; self._edges=edges
            self._closure=CongruenceClosure(); self._first_of_label={}
            self._reachability=IncrementalReachability(); self._reachability_edges=set()
            next_revision=self._revision+1
            commitment=mgq_commitment(classes=[],causal_edges=set(),query_fields=q,
                                     operations=ops,observations={},partitions=parts)
            structural_change=self.dynamics.observe(next_revision,
                MinimalQuotientReport({},(),(),True,True,True,True,True,(),(),(),(),(),
                                      CausalContract.STRICT,True),
                commitment,tuple())
            old_commitment=self._commitment
            changed=commitment!=old_commitment
            removed=tuple(sorted(old_merges if (old_merges:=set(self._report.generated_merges if self._report else ()) ) else set(),key=repr))
            self._revision=next_revision; self._report=None; self._commitment=commitment
            self._remember_state(next_revision)
            return IncrementalUpdate(next_revision,None,tuple(),tuple(),removed,changed,
                                     0,0,0,commitment,structural_change)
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
        retraction_requested=bool(retracted_nodes or retract_local_partitions or
                                   retract_operation_tables or retract_observations or
                                   retract_causal_edges)
        self._nodes=all_nodes; self._partitions=parts; self._operations=ops
        self._observations=obs; self._queries=q; self._edges=edges
        if retraction_requested:
            self._closure=CongruenceClosure(); self._first_of_label={}
            for x in all_nodes: self._closure.add(x)
            for _name,part in parts.items():
                first={}
                for x,label in part.items():
                    self._closure.identify(first.setdefault(label,x),x)
            for name,table in ops.items():
                for (a,b),result in table.items():
                    self._closure.add_row(name,a,b,result)
            self._closure.close()
            inspected=self._closure.rows_hashed
        else:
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
        if retraction_requested:
            self._reachability=IncrementalReachability(all_nodes)
            reach_stats=self._reachability.add_edges(edges)
            self._reachability_edges=set(edges)
        else:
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
        self._remember_state(next_revision)
        return IncrementalUpdate(self._revision,report,batch,added,removed,changed,inspected,
                                 reach_stats.inserted_edges,reach_stats.changed_rows,commitment,
                                 structural_change)

    def _remember_state(self, revision: int) -> None:
        state=(
            tuple(self._nodes),
            {name:dict(part) for name,part in self._partitions.items()},
            {name:dict(table) for name,table in self._operations.items()},
            dict(self._observations),
            tuple(self._queries),
            set(self._edges),
            self._commitment or "",
        )
        self._state_snapshots[revision]=state
        self._history[revision]=state

    def merge_nodes(self, *groups: Iterable[Hashable],
                    name: str='explicit_merge',
                    expected_revision: int|None=None) -> IncrementalUpdate:
        """Create one local partition merge group per supplied group."""
        with self._lock:
            partitions={}
            for label,group in enumerate(groups):
                values=tuple(dict.fromkeys(group))
                if len(values)<2: raise ValueError('a merge group must contain at least two nodes')
                if any(node not in self._nodes for node in values):
                    raise ValueError('merge nodes must belong to the current carrier')
                for node in values:
                    partitions[node]=label
            return self._apply_locked(
                nodes=(), local_partitions={name:partitions},
                operation_tables=None, observations=None, query_fields=None,
                causal_edges=(), retract_nodes=(),
                retract_local_partitions=None, retract_operation_tables=None,
                retract_observations=(), retract_causal_edges=(),
                expected_revision=expected_revision)

    def retract(self, *, nodes: Iterable[Hashable]=(),
                local_partitions: Mapping[str,Iterable[Hashable]]|None=None,
                operation_tables: Mapping[str,Iterable[tuple[Hashable,Hashable]]]|None=None,
                observations: Iterable[Hashable]=(),
                causal_edges: Iterable[tuple[Hashable,Hashable]]=(),
                expected_revision: int|None=None) -> IncrementalUpdate:
        """Atomically retract explicitly recorded facts and/or nodes."""
        return self.apply(retract_nodes=nodes,
                          retract_local_partitions=local_partitions,
                          retract_operation_tables=operation_tables,
                          retract_observations=observations,
                          retract_causal_edges=causal_edges,
                          expected_revision=expected_revision)

    def rollback_to(self, revision: int) -> IncrementalUpdate:
        """Restore a committed snapshot as a new revision."""
        with self._lock:
            if revision<0 or revision>self._revision:
                raise ValueError(f'revision {revision} is not available')
            if revision not in self._state_snapshots:
                raise ValueError(f'revision {revision} has no snapshot')
            (nodes,parts,ops,obs,q,edges,commitment)=self._state_snapshots[revision]
            old_report=self._report
            old_commitment=self._commitment
            self._nodes=list(nodes); self._partitions={k:dict(v) for k,v in parts.items()}
            self._operations={k:dict(v) for k,v in ops.items()}
            self._observations=dict(obs); self._queries=q; self._edges=set(edges)
            self._closure=CongruenceClosure(); self._first_of_label={}
            for node in nodes: self._closure.add(node)
            for _name,part in parts.items():
                first={}
                for node,label in part.items():
                    self._closure.identify(first.setdefault(label,node),node)
            for name,table in ops.items():
                for (a,b),result in table.items():
                    self._closure.add_row(name,a,b,result)
            self._closure.close()
            self._reachability=IncrementalReachability(nodes)
            self._reachability.add_edges(edges)
            self._reachability_edges=set(edges)
            if nodes:
                report=audit_minimal_quotient(nodes,parts,ops,obs,q,edges)
            else:
                report=None
            old_merges=set(old_report.generated_merges) if old_report else set()
            new_merges=set(report.generated_merges) if report else set()
            removed=tuple(sorted(old_merges-new_merges,key=repr))
            added=tuple(sorted(new_merges-old_merges,key=repr))
            next_revision=self._revision+1
            self.dynamics=QuotientDynamics()
            for snap_revision in range(1,revision+1):
                snap= self._state_snapshots.get(snap_revision)
                if snap is None: continue
                snap_nodes,snap_parts,snap_ops,snap_obs,snap_q,snap_edges,snap_commit=snap
                snap_report=(audit_minimal_quotient(snap_nodes,snap_parts,snap_ops,snap_obs,snap_q,snap_edges)
                             if snap_nodes else None)
                if snap_report is not None:
                    self.dynamics.observe(snap_revision,snap_report,snap_commit,
                                          tuple(snap_nodes))
            structural_change=(self.dynamics.observe(next_revision,report,commitment,tuple())
                               if report is not None else
                               StructuralChange(next_revision,'no_quotient_change',0,0,tuple(),tuple()))
            self._revision=next_revision; self._report=report
            self._commitment=commitment
            self._remember_state(next_revision)
            return IncrementalUpdate(next_revision,report,tuple(),added,removed,
                                     commitment!=old_commitment,0,0,0,commitment,
                                     structural_change)
