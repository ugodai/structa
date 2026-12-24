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
