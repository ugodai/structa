"""Invariant-based branch separation for explicitly declared partition rewrites.

The built-in merge-only system preserves the carrier and can only coarsen
partitions. Claims are conditional on this declared transformation contract.
"""
from __future__ import annotations
from dataclasses import dataclass
from itertools import combinations
from typing import Hashable
from ..quotient.quotient_transition_graph import Partition, QuotientTransitionGraph

@dataclass(frozen=True, slots=True)
class TransformationSystem:
    name: str
    preserves_carrier: bool
    allows_merge: bool
    allows_split: bool
    allows_add: bool = False
    allows_remove: bool = False

    @classmethod
    def merge_only(cls) -> "TransformationSystem":
        return cls("same-carrier-merge-only", True, True, False)

    @classmethod
    def split_only(cls) -> "TransformationSystem":
        return cls("same-carrier-split-only", True, False, True)

    @classmethod
    def merge_split(cls) -> "TransformationSystem":
        return cls("same-carrier-merge-split", True, True, True)

    @classmethod
    def carrier_changing(cls) -> "TransformationSystem":
        return cls("carrier-changing-merge-split", False, True, True, True, True)

@dataclass(frozen=True, slots=True)
class InvariantValue:
    name: str
    value: object
    preservation: str

@dataclass(frozen=True, slots=True)
class SeparationCertificate:
    source: int
    target: int
    invariant: str
    source_value: object
    target_value: object
    conclusion: str
    system: str

@dataclass(frozen=True, slots=True)
class InvariantAnalysisReport:
    system: str
    vertex_values: tuple[tuple[int, tuple[InvariantValue, ...]], ...]
    certificates: tuple[SeparationCertificate, ...]
    validated_edges: tuple[int, ...]
    rejected_edges: tuple[tuple[int, str], ...]


def carrier(partition: Partition) -> frozenset[Hashable]:
    return frozenset(node for block in partition for node in block)


def is_partition_coarsening(source: Partition, target: Partition) -> bool:
    """True iff target is a coarsening of source over exactly the same carrier."""
    if carrier(source) != carrier(target):
        return False
    source_block = {node: i for i, block in enumerate(source) for node in block}
    target_block = {node: i for i, block in enumerate(target) for node in block}
    # Every source block must be wholly contained in one target block.
    return all(len({target_block[n] for n in block}) == 1 for block in source)


def is_partition_refinement(source: Partition, target: Partition) -> bool:
    """True iff target only splits source blocks, preserving the carrier."""
    if carrier(source) != carrier(target):
        return False
    source_block = {node: i for i, block in enumerate(source) for node in block}
    target_block = {node: i for i, block in enumerate(target) for node in block}
    return all(len({source_block[n] for n in block}) == 1 for block in target)


class StructuralInvariantAnalysis:
    def __init__(self, graph: QuotientTransitionGraph,
                 system: TransformationSystem | None = None):
        self.graph = graph
        self.system = system or TransformationSystem.merge_only()

    def _values(self, partition: Partition) -> tuple[InvariantValue, ...]:
        vals=[]
        if self.system.preserves_carrier:
            vals.append(InvariantValue("carrier", carrier(partition), "preserved"))
        if self.system.allows_merge and not self.system.allows_split:
            vals.append(InvariantValue("class_count", len(partition), "monotone_nonincreasing"))
        elif self.system.allows_split and not self.system.allows_merge:
            vals.append(InvariantValue("class_count", len(partition), "monotone_non_decreasing"))
        return tuple(vals)

    def analyze(self) -> InvariantAnalysisReport:
        vertices={v.vertex_id:v.partition for v in self.graph.vertices}
        values={i:self._values(p) for i,p in vertices.items()}
        valid=[]; rejected=[]
        for index, edge in enumerate(self.graph.edges):
            source=vertices[edge.source]; target=vertices[edge.target]
            ok=True; reason=""
            same_carrier = carrier(source) == carrier(target)
            if self.system.preserves_carrier and not same_carrier:
                ok=False; reason="carrier changed under carrier-preserving system"
            elif not self.system.preserves_carrier and not (self.system.allows_add or self.system.allows_remove) and not same_carrier:
                ok=False; reason="carrier change is not permitted"
            elif same_carrier and self.system.allows_merge and not self.system.allows_split and not is_partition_coarsening(source,target):
                ok=False; reason="transition is not a merge-only coarsening"
            elif same_carrier and self.system.allows_split and not self.system.allows_merge and not is_partition_refinement(source,target):
                ok=False; reason="transition is not a split-only refinement"
            elif same_carrier and not self.system.allows_merge and not self.system.allows_split and source!=target:
                ok=False; reason="system permits no partition changes"
            (valid if ok else rejected).append(index if ok else (index,reason))
        certificates=[]
        ids=sorted(vertices)
        for a,b in combinations(ids,2):
            va={x.name:x for x in values[a]}; vb={x.name:x for x in values[b]}
            if "carrier" in va and va["carrier"].value != vb["carrier"].value:
                certificates.append(SeparationCertificate(a,b,"carrier",va["carrier"].value,
                    vb["carrier"].value,"mutually_unreachable",self.system.name))
            if "class_count" in va:
                ca, cb = va["class_count"].value, vb["class_count"].value
                monotonicity = va["class_count"].preservation
                if monotonicity == "monotone_nonincreasing" and ca < cb:
                    certificates.append(SeparationCertificate(a,b,"class_count",ca,cb,"source_cannot_reach_target",self.system.name))
                elif monotonicity == "monotone_nonincreasing" and ca > cb:
                    certificates.append(SeparationCertificate(b,a,"class_count",cb,ca,"source_cannot_reach_target",self.system.name))
                elif monotonicity == "monotone_non_decreasing" and ca > cb:
                    certificates.append(SeparationCertificate(a,b,"class_count",ca,cb,"source_cannot_reach_target",self.system.name))
                elif monotonicity == "monotone_non_decreasing" and ca < cb:
                    certificates.append(SeparationCertificate(b,a,"class_count",cb,ca,"source_cannot_reach_target",self.system.name))
        return InvariantAnalysisReport(self.system.name,
            tuple((i,values[i]) for i in ids),tuple(certificates),tuple(valid),tuple(rejected))
