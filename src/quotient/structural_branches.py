"""Branch analysis over an observed Quotient Transition Graph.

All separation claims are explicitly relative to recorded edges. This module
never infers impossibility in an unenumerated admissible transformation system.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

from .quotient_transition_graph import QuotientTransitionGraph


@dataclass(frozen=True, slots=True)
class StructuralBranchReport:
    vertex_count: int
    edge_count: int
    divergence_points: tuple[int, ...]
    convergence_pairs: tuple[tuple[int, int, tuple[int, ...]], ...]
    observed_incomparable_pairs: tuple[tuple[int, int], ...]
    strongly_connected_components: tuple[tuple[int, ...], ...]

class StructuralBranchAnalysis:
    """Summarize branching, convergence and observed reachability separation."""
    def __init__(self, graph: QuotientTransitionGraph):
        self.graph = graph

    def _adjacency(self):
        adj={v.vertex_id:set() for v in self.graph.vertices}
        for e in self.graph.edges:
            adj[e.source].add(e.target)
        return adj

    @staticmethod
    def _reachable_from(source, adj):
        seen={source}; stack=[source]
        while stack:
            u=stack.pop()
            for v in adj[u]-seen:
                seen.add(v); stack.append(v)
        return seen

    def analyze(self) -> StructuralBranchReport:
        adj=self._adjacency()
        reach={v:self._reachable_from(v,adj) for v in adj}
        divergence=tuple(sorted(v for v,targets in adj.items() if len(targets)>1))
        convergence=[]
        ids=sorted(adj)
        for a,b in combinations(ids,2):
            common=tuple(sorted((reach[a]&reach[b])-{a,b}))
            if common:
                convergence.append((a,b,common))
        incomparable=tuple((a,b) for a,b in combinations(ids,2)
                           if b not in reach[a] and a not in reach[b])
        # Tarjan SCC; singleton components are retained only when self-looped.
        index=0; indices={}; low={}; stack=[]; on_stack=set(); components=[]
        def visit(v):
            nonlocal index
            indices[v]=low[v]=index; index+=1; stack.append(v); on_stack.add(v)
            for w in adj[v]:
                if w not in indices:
                    visit(w); low[v]=min(low[v],low[w])
                elif w in on_stack: low[v]=min(low[v],indices[w])
            if low[v]==indices[v]:
                comp=[]
                while True:
                    w=stack.pop(); on_stack.remove(w); comp.append(w)
                    if w==v: break
                if len(comp)>1 or v in adj[v]: components.append(tuple(sorted(comp)))
        for v in ids:
            if v not in indices: visit(v)
        return StructuralBranchReport(len(ids),len(self.graph.edges),divergence,
            tuple(convergence),incomparable,tuple(sorted(components)))
