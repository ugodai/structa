from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.witness_receipts import WitnessReceipt, create_witness_receipt
from structa.evidence.witness_state import WitnessStateStore, ReplayConflict
from structa.evidence.replication import *
Z='00'*32
def pub(k):return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
def make_receipt(wid,key,seq=1):
    return WitnessReceipt(wid,'11'*32,'22'*32,1,seq,'33'*32,Z,'44'*32,key.sign(b'dummy'))
def test_delta_sign_verify_apply_and_replay(tmp_path):
    source=Ed25519PrivateKey.generate(); witness=Ed25519PrivateKey.generate(); r=create_witness_receipt_from_test(witness)
    d=create_signed_delta('source','00'*32,1,(r,),(('peer',2,'55'*32),),source)
    v=verify_signed_delta(d,{'source':pub(source)},{'w':pub(witness)},'00'*32)
    assert v.valid and v.accepted_receipts==1
    with WitnessStateStore(tmp_path/'t.db') as store:
        assert apply_verified_delta(d,v,store)
        assert len(store.receipts())==1 and store.peer_cursors()[0].sequence==2
        assert store.verify_event_log()
def create_witness_receipt_from_test(key):
    from structa.anchoring.witness_receipts import WitnessReceipt, WITNESS_RECEIPT_DOMAIN
    from structa.dag.encoding import raw, u
    from structa.anchoring.anchor_store import _digest
    wid='w'; hist='11'*32;gen='22'*32;pol='33'*32;prev='00'*32;anchor='44'*32
    msg=WITNESS_RECEIPT_DOMAIN+u(len(raw(wid)),32)+raw(wid)+_digest(hist)+_digest(gen)+u(1,32)+u(1,64)+_digest(pol)+_digest(prev)+_digest(anchor)
    return WitnessReceipt(wid,hist,gen,1,1,pol,prev,anchor,key.sign(msg))
def test_delta_tampering_and_wrong_base_rejected():
    src=Ed25519PrivateKey.generate(); d=create_signed_delta('src','aa'*32,1,(),(),src)
    assert not verify_signed_delta(d,{'src':pub(src)},{},'bb'*32).valid
    assert not verify_signed_delta(replace(d,target_sequence=2),{'src':pub(src)},{},'aa'*32).valid
def test_multi_source_conflict_is_reported_not_chosen():
    a=Ed25519PrivateKey.generate();b=Ed25519PrivateKey.generate();r1=create_witness_receipt_from_test(a);r2=replace(r1,history_commitment='aa'*32)
    d1=create_signed_delta('a','00'*32,1,(r1,),(),a);d2=create_signed_delta('b','00'*32,1,(r2,),(),b)
    plan=plan_multi_source_recovery((d1,d2))
    assert not plan.receipts and plan.conflicts[0][:2]==('w',1)
def test_delta_apply_is_atomic_on_cursor_conflict(tmp_path):
    src=Ed25519PrivateKey.generate();w=Ed25519PrivateKey.generate();r=create_witness_receipt_from_test(w)
    d=create_signed_delta('s','00'*32,1,(r,),(('p',1,'55'*32),),src)
    v=verify_signed_delta(d,{'s':pub(src)},{'w':pub(w)})
    with WitnessStateStore(tmp_path/'s.db') as store:
        store.update_peer_cursor('p',2,'66'*32)
        import pytest
        with pytest.raises(ReplayConflict):apply_verified_delta(d,v,store)
        assert not store.receipts()
