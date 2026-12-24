import pytest
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import create_anchor_checkpoint, verify_anchor_checkpoint, encode_anchor_checkpoint, decode_anchor_checkpoint, verify_history_against_checkpoint, CheckpointStatus, compare_anchor_histories

def history(graph_id='g', roots=('11','22','33')):
    out=[]; prev=ZERO_HASH
    for i, root in enumerate(roots, 1):
        r=root*32; snap=(hex(i)[2:])*64
        rh=anchor_record_hash(graph_id,i,r,snap,prev,None)
        out.append(AnchorRecord(graph_id,i,r,snap,prev,rh,None)); prev=rh
    return tuple(out)

def test_checkpoint_exact_and_extension():
    records=history(); cp=create_anchor_checkpoint(records[1])
    assert verify_history_against_checkpoint(records[:2],cp).status == CheckpointStatus.EXACT
    assert verify_history_against_checkpoint(records,cp).status == CheckpointStatus.EXTENDS

def test_checkpoint_detects_rollback_and_conflicting_fork():
    records=history(); cp=create_anchor_checkpoint(records[1])
    assert verify_history_against_checkpoint(records[:1],cp).status == CheckpointStatus.ROLLBACK
    fork=history(roots=('11','aa','bb'))
    assert verify_history_against_checkpoint(fork,cp).status == CheckpointStatus.CONFLICT

def test_checkpoint_encoding_roundtrip_and_tamper_rejection():
    cp=create_anchor_checkpoint(history()[0]); encoded=encode_anchor_checkpoint(cp)
    assert decode_anchor_checkpoint(encoded) == cp
    with pytest.raises(ValueError): decode_anchor_checkpoint(encoded+b'!')
    bad=type(cp)(cp.graph_id,cp.sequence,cp.record_hash,cp.graph_root,cp.snapshot_hash,'00'*32)
    assert not verify_anchor_checkpoint(bad)

def test_fork_comparison_does_not_choose_longer_history():
    left=history(roots=('11','22'))
    right=history(roots=('11','aa','bb'))
    result=compare_anchor_histories(left,right)
    assert result.common_prefix_length == 1
    assert result.divergence_sequence == 2
    assert result.left_length < result.right_length
    assert result.longer_history_selected is False

def test_fork_comparison_same_history():
    records=history(); result=compare_anchor_histories(records,records)
    assert result.same_history and result.divergence_sequence is None
