from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.evidence.gossip import AnchorAnnouncement, GossipBatch, ConnectivitySnapshot, create_anchor_announcement, verify_announcement, reconcile_gossip, detect_partition, aggregate_evidence
from structa.anchoring.witness_receipts import WitnessReceipt

ZERO='00'*32

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def receipt(wid, key, seq=1, history='11'*32, anchor='22'*32, parent=ZERO):
    # A receipt-shaped signed statement; receipt signature is independently checked by publication verifier.
    from structa.anchoring.witness_receipts import _witness_receipt_message, WITNESS_RECEIPT_DOMAIN
    from structa.dag.encoding import raw, u
    msg=(WITNESS_RECEIPT_DOMAIN+u(len(raw(wid)),32)+raw(wid)+bytes.fromhex(history)+bytes.fromhex('33'*32)+u(1,32)+u(seq,64)+bytes.fromhex('44'*32)+bytes.fromhex(parent)+bytes.fromhex(anchor))
    return WitnessReceipt(wid,history,'33'*32,1,seq,'44'*32,parent,anchor,key.sign(msg))

def test_announcement_signature_and_tamper_detection():
    k=Ed25519PrivateKey.generate(); r=receipt('w1',k)
    a=create_anchor_announcement(r,k); assert verify_announcement(a,{'w1':pub(k)})
    assert not verify_announcement(replace(a,sequence=2),{'w1':pub(k)})

def test_reconciliation_reports_divergence_without_fork_choice():
    keys={f'w{i}':Ed25519PrivateKey.generate() for i in range(2)}
    anns=tuple(create_anchor_announcement(receipt(w,k,history=h,anchor=a),k) for w,k,h,a in [
        ('w0',keys['w0'],'11'*32,'22'*32),('w1',keys['w1'],'aa'*32,'bb'*32)])
    report=reconcile_gossip(GossipBatch(anns),{w:pub(k) for w,k in keys.items()})
    assert report.divergent_sequences==(1,) and not report.rejected_witnesses
    assert len(report.valid_announcements)==2

def test_same_witness_conflicting_announcement_is_equivocation():
    k=Ed25519PrivateKey.generate(); keys={'w':pub(k)}
    a=create_anchor_announcement(receipt('w',k),k)
    b=create_anchor_announcement(receipt('w',k,history='aa'*32,anchor='bb'*32),k)
    report=reconcile_gossip(GossipBatch((a,b)),keys)
    assert report.equivocations==('w',)

def test_partition_snapshot_reports_isolation_and_asymmetry():
    result=detect_partition((ConnectivitySnapshot('a',('b','c'),('b',)),
        ConnectivitySnapshot('b',('a',),()),ConnectivitySnapshot('c',(),())))
    assert result.asymmetric_links==(('a','b'),)
    assert result.unreachable_pairs==(('a','b'),('a','c'))
    assert result.isolated_witnesses==('b','c')

def test_evidence_aggregation_is_order_independent_and_deduplicated():
    k=Ed25519PrivateKey.generate(); a=create_anchor_announcement(receipt('w',k),k)
    x=aggregate_evidence(GossipBatch((a,a),()))
    y=aggregate_evidence(GossipBatch((a,),()))
    assert x==y and len(x.announcement_hashes)==1
