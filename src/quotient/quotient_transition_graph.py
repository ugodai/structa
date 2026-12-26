"""Finite observed transition graph of quotient partitions.

Vertices identify semantic partitions, not MGQ revisions. Edges retain revision
and transition metadata, so distinct histories may converge on one vertex.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Hashable

from .partition import validate_partition

Partition = tuple[tuple[Hashable, ...], ...]

@dataclass(frozen=True, slots=True)
class QuotientVertex:
    vertex_id: int
    partition: Partition

@dataclass(frozen=True, slots=True)
class QuotientTransition:
    source: int
    target: int
    revision: int
    kind: str
    commitment: str

class QuotientTransitionGraph:
    def __init__(self):
        self._vertices: list[QuotientVertex] = []
        self._by_partition: dict[frozenset[frozenset[Hashable]], int] = {}
        self._edges: list[QuotientTransition] = []
        self._last_vertex: int | None = None
        self._revision_vertex: dict[int, int] = {}

    @staticmethod
    def _key(partition: Partition):
        return frozenset(frozenset(cls) for cls in partition)

    @property
    def vertices(self): return tuple(self._vertices)
    @property
    def edges(self): return tuple(self._edges)
    @property
    def revision_vertices(self): return dict(self._revision_vertex)

    def observe(self, revision: int, partition: Partition, kind: str, commitment: str) -> tuple[int, QuotientTransition | None]:
        target = self.add_vertex(partition)
        transition = None
        if self._last_vertex is not None:
            transition = self.add_transition(self._last_vertex, target, revision, kind, commitment)
        self._last_vertex = target
        self._revision_vertex[revision] = target
        return target, transition

    def add_vertex(self, partition: Partition) -> int:
        """Intern a semantic partition without implying an observed transition."""
        validate_partition(partition)
        key=self._key(partition)
        target=self._by_partition.get(key)
        if target is None:
            target=len(self._vertices)
            self._by_partition[key]=target
            self._vertices.append(QuotientVertex(target,partition))
        return target

    def add_transition(self, source: int, target: int, revision: int, kind: str, commitment: str) -> QuotientTransition:
        """Record an explicit observed/admissible transition between known states."""
        if source < 0 or target < 0 or source >= len(self._vertices) or target >= len(self._vertices):
            raise IndexError("unknown quotient vertex")
        transition=QuotientTransition(source,target,revision,kind,commitment)
        self._edges.append(transition)
        return transition

    def reachable(self, source: int, target: int) -> bool:
        if source < 0 or target < 0 or source >= len(self._vertices) or target >= len(self._vertices):
            raise IndexError("unknown quotient vertex")
        adjacency = [[] for _ in self._vertices]
        for edge in self._edges: adjacency[edge.source].append(edge.target)
        seen={source}; queue=deque([source])
        while queue:
            current=queue.popleft()
            if current == target: return True
            for nxt in adjacency[current]:
                if nxt not in seen: seen.add(nxt); queue.append(nxt)
        return False

    def transitions_between(self, source: int, target: int):
        return tuple(e for e in self._edges if e.source == source and e.target == target)
