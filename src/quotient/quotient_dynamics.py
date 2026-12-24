"""Observable dynamics of append-only quotient partitions.

This module records structural transitions; it does not alter MGQ closure semantics.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Hashable, Mapping
from .quotient_transition_graph import QuotientTransitionGraph

@dataclass(frozen=True, slots=True)
class MergeEvent:
    revision: int
    resulting_class: tuple[Hashable, ...]
    merged_previous_classes: tuple[tuple[Hashable, ...], ...]
    trigger: str = "closure"

@dataclass(frozen=True, slots=True)
class StructuralChange:
    revision: int
    kind: str
    before_class_count: int
    after_class_count: int
    added_nodes: tuple[Hashable, ...]
    merge_events: tuple[MergeEvent, ...]

@dataclass(frozen=True, slots=True)
class QuotientSnapshot:
    revision: int
    classes: tuple[tuple[Hashable, ...], ...]
    class_count: int
    commitment: str

class QuotientDynamics:
    """Track partition evolution over revisions of an append-only MGQ."""
    def __init__(self):
        self._snapshot: QuotientSnapshot | None = None
        self._snapshots: list[QuotientSnapshot] = []
        self._changes: list[StructuralChange] = []
        self._merge_events: list[MergeEvent] = []
        self.transition_graph = QuotientTransitionGraph()

    @staticmethod
    def _canonical_classes(report) -> tuple[tuple[Hashable, ...], ...]:
        groups: dict[int, list[Hashable]] = {}
        for node, label in report.classes.items():
            groups.setdefault(label, []).append(node)
        # Preserve carrier order within each class; sort classes by first member's
        # carrier position, which is stable for append-only histories.
        return tuple(tuple(members) for members in groups.values())

    @property
    def snapshot(self): return self._snapshot
    @property
    def snapshots(self): return tuple(self._snapshots)
    @property
    def changes(self): return tuple(self._changes)
    @property
    def merge_events(self): return tuple(self._merge_events)

    def observe(self, revision: int, report, commitment: str, added_nodes=()) -> StructuralChange:
        after = self._canonical_classes(report)
        before = self._snapshot.classes if self._snapshot else ()
        old_count = len(before)
        old_by_node = {node: cls for cls in before for node in cls}
        events=[]
        for cls in after:
            previous=[]
            for old_cls in before:
                if set(old_cls).intersection(cls):
                    previous.append(old_cls)
            if len(previous) > 1:
                events.append(MergeEvent(revision, cls, tuple(previous)))
        if events:
            kind = "merge"
        elif added_nodes:
            kind = "growth_without_merge"
        elif before != after:
            kind = "repartition"
        else:
            kind = "no_quotient_change"
        change=StructuralChange(revision,kind,old_count,len(after),tuple(added_nodes),tuple(events))
        snap=QuotientSnapshot(revision,after,len(after),commitment)
        self.transition_graph.observe(revision, after, kind, commitment)
        self._snapshot=snap; self._snapshots.append(snap); self._changes.append(change)
        self._merge_events.extend(events)
        return change
