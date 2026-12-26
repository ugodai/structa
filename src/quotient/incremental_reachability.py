"""Append-only transitive closure using sparse predecessor/successor sets.

An inserted edge updates only the predecessor x successor rectangle. This is
exact for insertion-only graphs; deletions require rebuilding or another method.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Hashable, Iterable


@dataclass(frozen=True, slots=True)
class ReachabilityStats:
    inserted_edges: int
    changed_rows: int
    set_union_ops: int

class IncrementalReachability:
    def __init__(self, nodes: Iterable[Hashable] = ()):
        self._nodes=[]; self._index={}; self._desc=[]; self._anc=[]; self._edges=set()
        self.add_nodes(nodes)

    def add_nodes(self, nodes):
        for node in nodes:
            if node in self._index: raise ValueError(f'duplicate node: {node!r}')
            self._index[node]=len(self._nodes); self._nodes.append(node)
            self._desc.append(set()); self._anc.append(set())

    def add_edges(self, edges):
        inserted=changed=ops=0
        for a,b in edges:
            if a not in self._index or b not in self._index: raise ValueError('edge endpoint outside graph')
            ia,ib=self._index[a],self._index[b]
            if (ia,ib) in self._edges: continue
            self._edges.add((ia,ib)); inserted+=1
            succ=self._desc[ib] | {ib}
            preds=self._anc[ia] | {ia}
            pids=tuple(preds); sids=tuple(succ)
            for p in pids:
                before=len(self._desc[p]); self._desc[p].update(succ); ops+=1
                if len(self._desc[p])!=before: changed+=1
            for s in sids:
                before=len(self._anc[s]); self._anc[s].update(preds); ops+=1
                if len(self._anc[s])!=before: changed+=1
        return ReachabilityStats(inserted,changed,ops)

    def reachable(self,a,b): return self._index[b] in self._desc[self._index[a]]
    def pairs(self): return {(self._nodes[i],self._nodes[j]) for i,row in enumerate(self._desc) for j in row}
    @property
    def edge_count(self): return len(self._edges)
    @property
    def node_count(self): return len(self._nodes)
