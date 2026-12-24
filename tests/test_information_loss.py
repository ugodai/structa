import pytest
from structa import construct_witness, minimum_state_bits, History


def test_same_node_can_have_distinct_external_histories():
    w = construct_witness('11' * 32)
    assert w.same_node_state
    assert w.histories_distinct
    assert w.commitments_distinct
    assert not w.records_reconstructible_from_commitment_alone


def test_pigeonhole_lower_bound():
    assert minimum_state_bits(1) == 0
    assert minimum_state_bits(2) == 1
    assert minimum_state_bits(257) == 9
    assert minimum_state_bits(2**256 + 1) == 257


def test_history_commitment_changes_when_provenance_changes():
    a = History('e', '22' * 32, 'created', 'source:A', 'approved')
    b = History('e', '22' * 32, 'created', 'source:B', 'approved')
    assert a.commitment != b.commitment


def test_invalid_history_count_rejected():
    for n in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            minimum_state_bits(n)
