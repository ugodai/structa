"""End-to-end integration tests across independent local witness nodes.

The nodes are separate SQLite stores; exchange is deliberately in-process so
these tests validate protocol composition without claiming network transport.
"""
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.witness_receipts import WitnessReceipt, WITNESS_RECEIPT_DOMAIN, verify_witness_publication, WitnessPublication
from structa.anchoring.anchor_store import _digest
from structa.dag.encoding import raw, u
from structa.evidence.witness_state import WitnessStateStore, ReplayConflict
from structa.evidence.recovery import TrustedRecoveryCheckpoint, create_signed_recovery_snapshot, verify_and_restore_snapshot
from structa.evidence.replication import create_signed_delta, verify_signed_delta, apply_verified_delta, plan_multi_source_recovery

ZERO='00'*32

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def receipt(wid, key, seq, history, previous, anchor):
    genesis='22'*32; policy='33'*32
    msg=(WITNESS_RECEIPT_DOMAIN+u(len(raw(wid)),32)+raw(wid)+_digest(history)+
         _digest(genesis)+u(1,32)+u(seq,64)+_digest(policy)+_digest(previous)+_digest(anchor))
    return WitnessReceipt(wid,history,genesis,1,seq,policy,previous,anchor,key.sign(msg))

def test_three_node_full_recovery_then_incremental_replication(tmp_path):
    witnesses={f'w{i}':Ed25519PrivateKey.generate() for i in range(3)}
    witness_keys={wid:pub(k) for wid,k in witnesses.items()}
    source_key=Ed25519PrivateKey.generate(); source_keys={'source':pub(source_key)}
    r0=receipt('w0',witnesses['w0'],1,'10'*32,ZERO,'a0'*32)
    r1=receipt('w1',witnesses['w1'],1,'11'*32,ZERO,'a1'*32)
    r2=receipt('w2',witnesses['w2'],2,'12'*32,'a1'*32,'a2'*32)

    # Node A accumulates initial state; node C recovers from a signed checkpoint.
    with WitnessStateStore(tmp_path/'node-a.db') as a:
        a.record_receipt(r0); a.record_receipt(r1); a.update_peer_cursor('node-b',1,'44'*32)
        snapshot=create_signed_recovery_snapshot(a,'source',10,source_key)
    checkpoint=TrustedRecoveryCheckpoint('source',10,snapshot.snapshot_commitment)
    with WitnessStateStore(tmp_path/'node-c.db') as c:
        restored=verify_and_restore_snapshot(snapshot,source_keys,checkpoint,c)
        assert restored.valid
        assert verify_witness_publication(WitnessPublication((r0,r1)),witness_keys,2).valid
        assert len(c.receipts())==2

    # Node B sends a separately signed delta; Node C validates then applies it.
    delta=create_signed_delta('source',snapshot.snapshot_commitment,2,(r2,),
                              (('node-b',2,'55'*32),),source_key)
    verified=verify_signed_delta(delta,source_keys,witness_keys,snapshot.snapshot_commitment)
    assert verified.valid
    with WitnessStateStore(tmp_path/'node-c.db') as c:
        assert apply_verified_delta(delta,verified,c)
        assert len(c.receipts())==3
        assert c.peer_cursors()[0].sequence==2
        assert c.verify_event_log()
    # Restart proves durable state and journal verification.
    with WitnessStateStore(tmp_path/'node-c.db') as c:
        assert len(c.receipts())==3 and c.verify_event_log()
        assert verify_witness_publication(WitnessPublication((r0,r1,r2)),witness_keys,2).valid

def test_multi_source_recovery_deduplicates_same_evidence_and_reports_fork():
    wa=Ed25519PrivateKey.generate(); wb=Ed25519PrivateKey.generate()
    source_a=Ed25519PrivateKey.generate(); source_b=Ed25519PrivateKey.generate()
    common=receipt('w0',wa,1,'10'*32,ZERO,'a0'*32)
    fork=receipt('w0',wa,1,'ff'*32,ZERO,'ff'*32)
    da=create_signed_delta('a',ZERO,1,(common,),(),source_a)
    db_same=create_signed_delta('b',ZERO,1,(common,),(),source_b)
    db_fork=create_signed_delta('b',ZERO,1,(fork,),(),source_b)
    same=plan_multi_source_recovery((da,db_same))
    assert len(same.receipts)==1 and not same.conflicts
    conflict=plan_multi_source_recovery((da,db_fork))
    assert not conflict.receipts and conflict.conflicts[0][:2]==('w0',1)

def test_delta_conflict_rolls_back_entire_batch(tmp_path):
    wa=Ed25519PrivateKey.generate(); source=Ed25519PrivateKey.generate()
    existing=receipt('w0',wa,1,'10'*32,ZERO,'a0'*32)
    conflicting=receipt('w0',wa,1,'ff'*32,ZERO,'ff'*32)
    delta=create_signed_delta('src',ZERO,1,(conflicting,),(('peer-x',1,'55'*32),),source)
    verification=verify_signed_delta(delta,{'src':pub(source)},{'w0':pub(wa)},ZERO)
    assert verification.valid
    with WitnessStateStore(tmp_path/'node.db') as node:
        node.record_receipt(existing)
        with __import__('pytest').raises(ReplayConflict): apply_verified_delta(delta,verification,node)
        assert len(node.receipts())==1 and not node.peer_cursors()
        assert node.verify_event_log()

def test_snapshot_restore_and_receipt_validation_are_separate(tmp_path):
    # A valid snapshot signer does not make an invalid witness signature valid.
    witness=Ed25519PrivateKey.generate(); source=Ed25519PrivateKey.generate()
    bad=replace(receipt('w0',witness,1,'10'*32,ZERO,'a0'*32),signature=b'\0'*64)
    with WitnessStateStore(tmp_path/'source.db') as src:
        src.record_receipt(bad)
        snap=create_signed_recovery_snapshot(src,'src',1,source)
    cp=TrustedRecoveryCheckpoint('src',1,snap.snapshot_commitment)
    with WitnessStateStore(tmp_path/'target.db') as target:
        assert verify_and_restore_snapshot(snap,{'src':pub(source)},cp,target).valid
        report=verify_witness_publication(WitnessPublication((bad,)),{'w0':pub(witness)},1)
        assert not report.valid
