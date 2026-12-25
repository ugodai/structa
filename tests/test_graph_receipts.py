from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import *
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import AnchorTrustStore, create_anchor_checkpoint, sign_anchor_checkpoint
from structa.dag.encoding import CanonicalEncodingError
from structa.evidence.gossip import GossipBatch, reconcile_gossip

def pub(k): return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def checkpoint(root):
    h = anchor_record_hash('g', 1, root, root, ZERO_HASH)
    return create_anchor_checkpoint(AnchorRecord('g', 1, root, root, ZERO_HASH, h))

@pytest.fixture
def env():
    anchor = Ed25519PrivateKey.generate(); ws = {w: Ed25519PrivateKey.generate() for w in ('w1', 'w2')}
    trust = AnchorTrustStore.from_public_keys([pub(anchor)])
    def receipt(w, root='aa' * 32):
        return create_graph_receipt(sign_anchor_checkpoint(checkpoint(root), anchor), trust, w, ws[w])
    return receipt, {w: pub(k) for w, k in ws.items()}

def test_threshold_and_roundtrip(env):
    receipt, keys = env; one = receipt('w1'); two = receipt('w2'); c = checkpoint('aa' * 32)
    assert verify_graph_receipts(c, (one, two), keys, 2).valid
    assert not verify_graph_receipts(c, (one, one), keys, 2).valid
    assert not verify_graph_receipts(c, (), keys, 1).valid
    assert decode_graph_receipt(encode_graph_receipt(one)) == one
    for bad in (encode_graph_receipt(one)[:-1], encode_graph_receipt(one) + b'\0'):
        with pytest.raises(CanonicalEncodingError): decode_graph_receipt(bad)

def test_tampering_and_forks(env):
    receipt, keys = env; c = checkpoint('aa' * 32)
    forged = replace(receipt('w1'), graph_root='bb' * 32)
    assert verify_graph_receipts(c, (forged,), keys).rejected_witnesses == ('w1',)
    result = verify_graph_receipts(c, (receipt('w1'), receipt('w2'), receipt('w2', 'bb' * 32)), keys, 1)
    assert not result.valid and result.conflicting_witnesses == ('w2',) and result.accepted_witnesses == ('w1',)

def test_witness_refuses_untrusted_checkpoint():
    signed = sign_anchor_checkpoint(checkpoint('aa' * 32), Ed25519PrivateKey.generate())
    with pytest.raises(ValueError):
        create_graph_receipt(signed, AnchorTrustStore.from_public_keys([]), 'w1', Ed25519PrivateKey.generate())

@pytest.mark.parametrize('minimum', [0, 1, 5])
def test_gossip_reports_unmet_threshold(minimum):
    report = reconcile_gossip(GossipBatch(), {}, minimum)
    assert not report.ok and report.errors

@pytest.mark.parametrize('forged_first', [False, True])
def test_forged_copy_does_not_disqualify_an_honest_witness(env, forged_first):
    receipt, keys = env; c = checkpoint('aa' * 32); good = receipt('w1')
    forged = replace(good, graph_root='bb' * 32)
    order = (forged, good) if forged_first else (good, forged)
    result = verify_graph_receipts(c, order, keys, 1)
    assert result.valid and result.accepted_witnesses == ('w1',) and result.invalid_receipts == 1
    assert not result.rejected_witnesses and not result.conflicting_witnesses

def test_signed_but_unrelated_receipt_still_fails(env):
    receipt, keys = env
    other = receipt('w1', 'bb' * 32)
    result = verify_graph_receipts(replace_sequence(), (other,), keys, 1)
    assert not result.valid and result.rejected_witnesses == ('w1',) and 'unrelated receipt' in result.errors

def replace_sequence():
    h = anchor_record_hash('g', 2, 'aa' * 32, 'aa' * 32, ZERO_HASH)
    return create_anchor_checkpoint(AnchorRecord('g', 2, 'aa' * 32, 'aa' * 32, ZERO_HASH, h))
