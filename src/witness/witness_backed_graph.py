"""Quotient transition graph whose edges require verified rewrite witnesses."""
from __future__ import annotations
from dataclasses import dataclass
from ..quotient.quotient_transition_graph import QuotientTransitionGraph, QuotientTransition
from ..quotient.partition import same_partition
from .rewrite_witness import RewriteWitness, WitnessVerification, verify_witness
from .structural_invariants import TransformationSystem
from .witness_encoding import rewrite_witness_hash, witnessed_transition_commitment
from .state_encoding import partition_state_commitment

@dataclass(frozen=True, slots=True)
class WitnessBackedTransition:
    source: int
    target: int
    revision: int
    kind: str
    commitment: str
    witness: RewriteWitness
    witness_hash: str
    transition_commitment: str

@dataclass(frozen=True, slots=True)
class WitnessedTransitionResult:
    accepted: bool
    transition: WitnessBackedTransition | None
    verification: WitnessVerification

@dataclass(frozen=True, slots=True)
class GraphIntegrityReport:
    valid: bool
    vertex_count: int
    edge_count: int
    errors: tuple[str, ...]

class WitnessBackedTransitionGraph:
    """A QTG-compatible state registry with witness-gated directed edges.

    Vertices are interned by the underlying QTG. An edge is appended only after
    the witness independently verifies and exactly matches both endpoint states.
    """
    def __init__(self, system: TransformationSystem):
        self.system = system
        self._graph = QuotientTransitionGraph()
        self._edges: list[WitnessBackedTransition] = []
        self._state_commitments: dict[int, str] = {}

    @property
    def vertices(self): return self._graph.vertices
    @property
    def edges(self): return tuple(self._edges)

    def add_vertex(self, partition):
        state_commitment = partition_state_commitment(partition)
        vertex_id = self._graph.add_vertex(partition)
        previous = self._state_commitments.get(vertex_id)
        if previous is not None and previous != state_commitment:
            raise ValueError("canonical state commitment conflicts with existing vertex")
        self._state_commitments[vertex_id] = state_commitment
        return vertex_id

    def add_transition(self, source: int, target: int, revision: int,
                       kind: str, commitment: str,
                       witness: RewriteWitness) -> WitnessedTransitionResult:
        if source < 0 or target < 0 or source >= len(self.vertices) or target >= len(self.vertices):
            raise IndexError("unknown quotient vertex")
        verification = verify_witness(witness, self.system)
        errors = list(verification.errors)
        if verification.operation == "invalid":
            return WitnessedTransitionResult(False, None, verification)
        if not same_partition(witness.before, self.vertices[source].partition):
            errors.append("witness before-state does not match source vertex")
        if not same_partition(witness.after, self.vertices[target].partition):
            errors.append("witness after-state does not match target vertex")
        if errors:
            return WitnessedTransitionResult(False, None,
                WitnessVerification(False, verification.operation, tuple(errors)))
        if source not in self._state_commitments or target not in self._state_commitments:
            errors.append("source and target vertices must have state commitments")
            return WitnessedTransitionResult(False, None,
                WitnessVerification(False, verification.operation, tuple(errors)))
        source_commitment = self._state_commitments[source]
        target_commitment = self._state_commitments[target]
        witness_hash = rewrite_witness_hash(witness).hex()
        transition_commitment = witnessed_transition_commitment(source_commitment, witness, target_commitment)
        edge = WitnessBackedTransition(source, target, revision, kind, transition_commitment,
                                       witness, witness_hash, transition_commitment)
        self._edges.append(edge)
        return WitnessedTransitionResult(True, edge, verification)

    def verify_transition(self, edge: WitnessBackedTransition) -> WitnessVerification:
        errors=[]
        if edge.source not in self._state_commitments or edge.target not in self._state_commitments:
            errors.append("unknown endpoint commitment")
        else:
            expected_hash = rewrite_witness_hash(edge.witness).hex()
            expected_commitment = witnessed_transition_commitment(
                self._state_commitments[edge.source], edge.witness,
                self._state_commitments[edge.target])
            if edge.witness_hash != expected_hash:
                errors.append("witness hash mismatch")
            if edge.transition_commitment != expected_commitment or edge.commitment != expected_commitment:
                errors.append("transition commitment mismatch")
        structural = verify_witness(edge.witness, self.system)
        errors.extend(structural.errors)
        if structural.operation == "invalid":
            return WitnessVerification(False, structural.operation, tuple(errors))
        if not same_partition(edge.witness.before, self.vertices[edge.source].partition):
            errors.append("witness before-state does not match source vertex")
        if not same_partition(edge.witness.after, self.vertices[edge.target].partition):
            errors.append("witness after-state does not match target vertex")
        return WitnessVerification(not errors, structural.operation, tuple(errors))

    def audit(self) -> GraphIntegrityReport:
        errors=[]
        for vertex in self.vertices:
            expected=partition_state_commitment(vertex.partition)
            actual=self._state_commitments.get(vertex.vertex_id)
            if actual != expected:
                errors.append(f"vertex {vertex.vertex_id}: state commitment mismatch")
        for index, edge in enumerate(self._edges):
            if edge.source < 0 or edge.target < 0 or edge.source >= len(self.vertices) or edge.target >= len(self.vertices):
                errors.append(f"edge {index}: unknown endpoint")
                continue
            result=self.verify_transition(edge)
            if not result.valid:
                errors.extend(f"edge {index}: {error}" for error in result.errors)
        return GraphIntegrityReport(not errors,len(self.vertices),len(self._edges),tuple(errors))

    def export_snapshot(self):
        from .graph_integrity import GraphSnapshot, SnapshotVertex, SnapshotEdge
        vertices=tuple(SnapshotVertex(v.vertex_id,v.partition) for v in self.vertices)
        edges=tuple(SnapshotEdge(e.source,e.target,e.revision,e.kind,e.witness) for e in self._edges)
        return GraphSnapshot(self.system,vertices,edges)

    def integrity_manifest(self):
        from .graph_integrity import build_integrity_manifest
        return build_integrity_manifest(self.export_snapshot())

    def reachable(self, source: int, target: int) -> bool:
        # Reachability uses accepted witnessed edges only.
        adjacency = {v.vertex_id: [] for v in self.vertices}
        for edge in self._edges: adjacency[edge.source].append(edge.target)
        if source not in adjacency or target not in adjacency:
            raise IndexError("unknown quotient vertex")
        seen={source}; stack=[source]
        while stack:
            current=stack.pop()
            if current == target: return True
            for nxt in adjacency[current]:
                if nxt not in seen: seen.add(nxt); stack.append(nxt)
        return False

    def transitions_between(self, source: int, target: int):
        return tuple(e for e in self._edges if e.source == source and e.target == target)
