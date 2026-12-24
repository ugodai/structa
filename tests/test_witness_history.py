from dataclasses import replace
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa.anchoring.witness_receipts import (WitnessPublication, create_witness_receipt,
    verify_witness_publication)
from structa.evidence.gossip import GossipBatch, create_anchor_announcement, reconcile_gossip
from structa.evidence.replication import create_signed_delta, verify_signed_delta

def pub(k): return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def receipt(key, seq, history='11', witness='w'):
    anchor = SimpleNamespace(history_commitment=history * 32, genesis_commitment='22' * 32, policy_count=1,
        latest_sequence=seq, latest_policy_commitment='33' * 32, previous_anchor_hash='00' * 32,
        anchor_hash=history * 32)
    return create_witness_receipt(anchor, witness, key)

def check(key, *receipts):
    return verify_witness_publication(WitnessPublication(receipts), {'w': pub(key)})

def test_one_witness_history_is_accepted_everywhere():
    key, source = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    history = (receipt(key, 1, 'aa'), receipt(key, 2, 'bb'))
    assert check(key, *history, history[0]).valid
    batch = GossipBatch(tuple(create_anchor_announcement(r, key) for r in history), history)
    report = reconcile_gossip(batch, {'w': pub(key)})
    assert report.ok and report.accepted_witnesses == ('w',)
    delta = create_signed_delta('s', '00' * 32, 2, history, (), source)
    assert verify_signed_delta(delta, {'s': pub(source)}, {'w': pub(key)}).valid

def test_conflict_at_one_sequence_is_equivocation():
    key = Ed25519PrivateKey.generate()
    pair = (receipt(key, 2, 'aa'), receipt(key, 2, 'bb'))
    for result in (check(key, *pair), check(key, receipt(key, 1), *pair)):
        assert not result.valid and result.equivocations == ('w',) and not result.accepted_witnesses
    batch = GossipBatch(tuple(create_anchor_announcement(r, key) for r in pair))
    assert reconcile_gossip(batch, {'w': pub(key)}).equivocations == ('w',)

def test_every_receipt_signature_is_checked():
    key = Ed25519PrivateKey.generate()
    bad = replace(receipt(key, 2), signature=b'\0' * 64)
    assert not check(key, receipt(key, 1), bad).valid
