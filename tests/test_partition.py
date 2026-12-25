from dataclasses import replace
import pytest
from structa import *
from structa.quotient.quotient_transition_graph import QuotientTransitionGraph
from structa.witness.graph_integrity import GraphSnapshot, SnapshotVertex, build_integrity_manifest, verify_graph_snapshot
from structa.witness.rewrite_witness import RewriteWitness, create_witness, verify_witness
from structa.witness.state_encoding import partition_state_commitment
from structa.witness.structural_invariants import TransformationSystem
from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph

SYSTEM = TransformationSystem.merge_only()
BAD = [(('a', 'b'), ('b',)), (('a', 'a'),), ((), ('a',)), ('ab',), (([1],),)]
GOOD = (('a',), ('b',))

@pytest.mark.parametrize('bad', BAD)
def test_invalid_partitions_are_refused_everywhere(bad):
    for call in (lambda: validate_partition(bad), lambda: partition_state_commitment(bad),
                 lambda: QuotientTransitionGraph().add_vertex(bad),
                 lambda: WitnessBackedTransitionGraph(SYSTEM).add_vertex(bad),
                 lambda: create_witness(GOOD, bad, SYSTEM)):
        with pytest.raises(InvalidPartition): call()
    forged = RewriteWitness(SYSTEM.name, 'merge', GOOD, bad, (), '')
    assert verify_witness(forged, SYSTEM).operation == 'invalid'

@pytest.mark.parametrize('bad', BAD[:3])
def test_snapshot_with_invalid_partition_is_refused(bad):
    good = GraphSnapshot(SYSTEM, (SnapshotVertex(0, GOOD),), ())
    manifest = build_integrity_manifest(good)
    result = verify_graph_snapshot(replace(good, vertices=(SnapshotVertex(0, bad),)), manifest)
    assert not result.valid and 'invalid partition' in result.errors[0]

def test_reordering_is_identity_not_merge():
    witness = create_witness((('a', 'b'), ('c',)), (('c',), ('b', 'a')), SYSTEM)
    assert witness.operation == 'identity' and witness.affected_relata == ()
    assert verify_witness(witness, SYSTEM).valid
    assert not verify_witness(replace(witness, operation='merge'), SYSTEM).valid

def test_witness_matches_vertex_regardless_of_order():
    graph = WitnessBackedTransitionGraph(SYSTEM)
    a, b = graph.add_vertex(GOOD), graph.add_vertex((('a', 'b'),))
    witness = create_witness((('b',), ('a',)), (('b', 'a'),), SYSTEM)
    assert graph.add_transition(a, b, 1, 'merge', 'c', witness).accepted and graph.audit().valid
    assert verify_graph_snapshot(graph.export_snapshot(), graph.integrity_manifest()).valid

def test_duplicate_vertices_are_refused():
    snapshot = GraphSnapshot(SYSTEM, (SnapshotVertex(0, GOOD), SnapshotVertex(1, GOOD[::-1])), ())
    result = verify_graph_snapshot(snapshot, build_integrity_manifest(snapshot))
    assert not result.valid and 'duplicate partition' in result.errors[0]
