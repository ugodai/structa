import pytest
from structa.evidence.witness_state import WitnessStateCorrupt
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.witness_receipts import WitnessReceipt
from structa.evidence.witness_state import WitnessStateStore
from structa.evidence.recovery import TrustedRecoveryCheckpoint, create_signed_recovery_snapshot, verify_signed_recovery_snapshot, verify_and_restore_snapshot
Z='00'*32
def pub(k):return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def receipt():return WitnessReceipt('w1','11'*32,'22'*32,1,3,'33'*32,Z,'44'*32,b'x'*64)
def test_canonical_signed_snapshot_and_restore(tmp_path):
    key=Ed25519PrivateKey.generate(); source=tmp_path/'source.db'; target=tmp_path/'target.db'
    with WitnessStateStore(source) as s:
        s.record_receipt(receipt());s.update_peer_cursor('peer',8,'55'*32)
        snap=create_signed_recovery_snapshot(s,'snapshot-authority',12,key)
    cp=TrustedRecoveryCheckpoint('snapshot-authority',12,snap.snapshot_commitment)
    assert verify_signed_recovery_snapshot(snap,{'snapshot-authority':pub(key)},cp).valid
    with WitnessStateStore(target) as t:
        assert verify_and_restore_snapshot(snap,{'snapshot-authority':pub(key)},cp,t).valid
        assert len(t.receipts())==1 and t.peer_cursors()[0].sequence==8
        assert t.verify_event_log()

def test_snapshot_tampering_wrong_key_and_rollback_rejected(tmp_path):
    key=Ed25519PrivateKey.generate(); other=Ed25519PrivateKey.generate()
    with WitnessStateStore(tmp_path/'s.db') as s:snap=create_signed_recovery_snapshot(s,'auth',9,key)
    cp=TrustedRecoveryCheckpoint('auth',9,snap.snapshot_commitment)
    keys={'auth':pub(key)}
    assert not verify_signed_recovery_snapshot(replace(snap,snapshot_bytes=snap.snapshot_bytes+b' '),keys,cp).valid
    assert not verify_signed_recovery_snapshot(snap,{'auth':pub(other)},cp).valid
    assert not verify_signed_recovery_snapshot(replace(snap,sequence=8),keys,cp).valid

def test_same_checkpoint_sequence_requires_same_commitment(tmp_path):
    key=Ed25519PrivateKey.generate()
    with WitnessStateStore(tmp_path/'s.db') as s:snap=create_signed_recovery_snapshot(s,'auth',2,key)
    cp=TrustedRecoveryCheckpoint('auth',2,'aa'*32)
    assert not verify_signed_recovery_snapshot(snap,{'auth':pub(key)},cp).valid

def test_restore_requires_empty_target(tmp_path):
    key=Ed25519PrivateKey.generate()
    with WitnessStateStore(tmp_path/'s.db') as s:snap=create_signed_recovery_snapshot(s,'auth',2,key)
    cp=TrustedRecoveryCheckpoint('auth',2,snap.snapshot_commitment)
    with WitnessStateStore(tmp_path/'t.db') as t:
        t.update_peer_cursor('already',1,'66'*32)
        assert not verify_and_restore_snapshot(snap,{'auth':pub(key)},cp,t).valid

def signed(key, wid, seq):
    from structa.anchoring.witness_receipts import create_witness_receipt
    from types import SimpleNamespace
    anchor = SimpleNamespace(history_commitment='11'*32, genesis_commitment='22'*32, policy_count=1,
        latest_sequence=seq, latest_policy_commitment='33'*32, previous_anchor_hash=Z, anchor_hash='44'*32)
    return create_witness_receipt(anchor, wid, key)

@pytest.mark.parametrize('trusted', [True, False])
def test_restored_receipts_keep_signatures_and_can_be_checked(tmp_path, trusted):
    signer, witness = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    receipts = (signed(witness, 'w1', 1), signed(witness, 'w1', 2))
    with WitnessStateStore(tmp_path/'s.db') as s:
        for r in receipts: s.record_receipt(r)
        snap = create_signed_recovery_snapshot(s, 'auth', 1, signer)
    cp = TrustedRecoveryCheckpoint('auth', 1, snap.snapshot_commitment)
    keys = {'w1': pub(witness if trusted else signer)}
    with WitnessStateStore(tmp_path/'t.db') as t:
        result = verify_and_restore_snapshot(snap, {'auth': pub(signer)}, cp, t, keys)
        assert result.valid is trusted and result.receipts_verified is trusted
        assert t.signed_receipts() == (receipts if trusted else ())

def test_missing_body_is_reported_and_backfilled(tmp_path):
    with WitnessStateStore(tmp_path/'s.db') as s:
        s.record_receipt(receipt())
        s.db.execute('DELETE FROM receipt_bodies')
        with pytest.raises(WitnessStateCorrupt): s.signed_receipts()
        assert not s.record_receipt(receipt())
        assert s.signed_receipts() == (receipt(),)
