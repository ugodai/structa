from dataclasses import replace
import sqlite3, pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from structa.anchoring.witness_receipts import WitnessReceipt
from structa.evidence.witness_state import WitnessStateStore, WitnessStateCorrupt, ReplayConflict

Z='00'*32

def receipt(wid='w1',seq=1,history='11'*32,anchor='22'*32,sig=b'x'*64):
    return WitnessReceipt(wid,history,'33'*32,1,seq,'44'*32,Z,anchor,sig)

def test_receipt_durable_across_restart_and_idempotent(tmp_path):
    path=tmp_path/'witness.db'; r=receipt()
    with WitnessStateStore(path) as store:
        assert store.record_receipt(r) is True
        assert store.record_receipt(r) is False
    with WitnessStateStore(path) as store:
        assert len(store.receipts())==1 and store.verify_event_log()

def test_conflicting_same_witness_sequence_is_replay_conflict(tmp_path):
    with WitnessStateStore(tmp_path/'w.db') as store:
        store.record_receipt(receipt())
        with pytest.raises(ReplayConflict): store.record_receipt(receipt(history='aa'*32,anchor='bb'*32))
        assert len(store.receipts())==1

def test_peer_cursor_monotonicity_and_idempotence(tmp_path):
    with WitnessStateStore(tmp_path/'w.db') as store:
        assert store.update_peer_cursor('peer-a',4,'55'*32)
        assert not store.update_peer_cursor('peer-a',4,'55'*32)
        assert store.update_peer_cursor('peer-a',7,'66'*32)
        with pytest.raises(ReplayConflict): store.update_peer_cursor('peer-a',6,'77'*32)
        with pytest.raises(ReplayConflict): store.update_peer_cursor('peer-a',7,'77'*32)
        assert store.peer_cursors()[0].sequence==7

def test_recovery_snapshot_survives_restart(tmp_path):
    path=tmp_path/'w.db'
    with WitnessStateStore(path) as store:
        store.record_receipt(receipt())
        store.update_peer_cursor('peer-b',9,'77'*32)
    with WitnessStateStore(path) as store:
        receipts,cursors=store.recovery_snapshot()
        assert receipts[0].witness_id=='w1' and cursors[0].sequence==9

def test_event_log_tampering_is_detected(tmp_path):
    path=tmp_path/'w.db'
    with WitnessStateStore(path) as store: store.record_receipt(receipt())
    db=sqlite3.connect(path); db.execute("UPDATE events SET payload_hash=? WHERE seq=1",('aa'*32,)); db.commit(); db.close()
    with pytest.raises(WitnessStateCorrupt): WitnessStateStore(path)
