"""Persistent append-only MGQ engine with DSU operation closure.

The DSU and operation rows persist across revisions. A full snapshot audit remains
available as a correctness oracle for this finite reference implementation.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Hashable, Mapping, Iterable
from .minimal_quotient import MinimalQuotientReport, audit_minimal_quotient, _reachability
from .incremental_reachability import IncrementalReachability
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
    """Persistent DSU with append-only inputs; audits each revision against oracle."""
    def __init__(self):
        self._nodes=[]; self._parent={}; self._rank={}
        self._partitions={}; self._operations={}; self._observations={}
        self._queries=(); self._edges=set(); self._revision=0
        self._report=None; self._commitment=None; self._merge_pairs=set()
        self._members={}; self._row_index={}; self._row_count=0
        self._rows=[]; self._indexed_rows=set()
        self._reachability=IncrementalReachability()
        self._reachability_edges=set()
        self.dynamics=QuotientDynamics()

    @property
    def revision(self): return self._revision
    @property
    def report(self): return self._report

    def _find(self, x):
        p=self._parent[x]
        while p != self._parent[p]:
            self._parent[p]=self._parent[self._parent[p]]; p=self._parent[p]
        self._parent[x]=p
        return p

    def _union(self,a,b):
        ra,rb=self._find(a),self._find(b)
        if ra==rb: return False
        if self._rank[ra] < self._rank[rb]: ra,rb=rb,ra
        self._parent[rb]=ra
        self._members[ra].update(self._members.pop(rb))
        if self._rank[ra]==self._rank[rb]: self._rank[ra]+=1
        self._merge_pairs.add(tuple(sorted((a,b),key=lambda x:self._order[x])))
        return True

    def _close_operations(self, seed_nodes=()):
        """Process only operation rows touched by newly merged/input classes."""
        queue=list(seed_nodes)
        queued=set(queue)
        inspected=0
        # A first-time row must be considered even if none of its arguments merged.
        pending_rows=set(range(self._row_count)) - self._indexed_rows
        self._indexed_rows.update(pending_rows)
        def add_class(root):
            root=self._find(root)
            if root not in queued:
                queue.append(root); queued.add(root)
        while queue or pending_rows:
            if pending_rows:
                candidate=set(pending_rows); pending_rows.clear()
            else:
                root=self._find(queue.pop(0)); queued.discard(root)
                candidate=set()
                for node in self._members[root]:
                    candidate.update(self._row_index.get(node, ()))
            # Expand seeds to complete operation buckets: a newly inserted row
            # can collide with an older row whose arguments were already equivalent.
            expanded=set(candidate)
            for rid in tuple(candidate):
                op_name,(a,b),_ = self._rows[rid]
                ra,rb=self._find(a),self._find(b)
                possible=set()
                for node in self._members[ra]: possible.update(self._row_index.get(node,()))
                for node in self._members[rb]: possible.update(self._row_index.get(node,()))
                for other in possible:
                    other_op,(oa,ob),_=self._rows[other]
                    if other_op==op_name and self._find(oa)==ra and self._find(ob)==rb:
                        expanded.add(other)
            buckets={}
            for rid in expanded:
                inspected += 1
                op_name, (a,b), result = self._rows[rid]
                key=(op_name,self._find(a),self._find(b))
                buckets.setdefault(key,[]).append(result)
            for results in buckets.values():
                defined=[r for r in results if r is not None]
                if len(defined)>1:
                    first=defined[0]
                    for other in defined[1:]:
                        ra,rb=self._find(first),self._find(other)
                        if ra != rb:
                            # Determine both classes before union, then enqueue merged root.
                            self._union(first,other)
                            root=self._find(first)
                            add_class(root)
        return inspected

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
        # Commit staged data and extend persistent DSU.
        old_merges=set(self._report.generated_merges) if self._report else set()
        self._order={x:i for i,x in enumerate(all_nodes)}
        self._parent=dict(self._parent); self._rank=dict(self._rank)
        for x in batch:
            self._parent[x]=x; self._rank[x]=0; self._members[x]={x}
        old_row_keys={ (name,key) for name,table in self._operations.items() for key in table }
        self._nodes=all_nodes; self._partitions=parts; self._operations=ops
        self._observations=obs; self._queries=q; self._edges=edges
        for name,table in ops.items():
            for key,result in table.items():
                if (name,key) in old_row_keys: continue
                rid=len(self._rows); self._rows.append((name,key,result))
                a,b=key
                self._row_index.setdefault(a,set()).add(rid)
                self._row_index.setdefault(b,set()).add(rid)
        self._row_count=len(self._rows)
        for part in parts.values():
            groups={}
            for x,label in part.items(): groups.setdefault(label,[]).append(x)
            for members in groups.values():
                for x in members[1:]: self._union(members[0],x)
        # New operation rows are considered immediately; all partition merges seed
        # their affected neighborhoods. Existing untouched rows are not rescanned.
        partition_seeds=tuple(x for part in (local_partitions or {}).values() for x in part)
        inspected=self._close_operations(seed_nodes=tuple(batch)+partition_seeds)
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
        for a in all_nodes:
            for b in all_nodes:
                if (self._find(a)==self._find(b)) != (report.classes[a]==report.classes[b]):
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
