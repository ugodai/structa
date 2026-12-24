from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import *
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import AnchorTrustStore, create_anchor_checkpoint, sign_anchor_checkpoint

def pub(k): return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def chain(*roots, start=()):
    records = list(start)
    for root in roots:
        prev = records[-1].record_hash if records else ZERO_HASH
        seq = len(records) + 1; r = root * 64
        records.append(AnchorRecord('g', seq, r, r, prev, anchor_record_hash('g', seq, r, r, prev)))
    return tuple(records)

@pytest.fixture
def env(tmp_path):
    anchor, key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    trust = AnchorTrustStore.from_public_keys([pub(anchor)])
    opened = []
    def make():
        opened.append(GraphWitness(tmp_path / 'w.db', 'w1', key, trust)); return opened[-1]
    def sign(history): return sign_anchor_checkpoint(create_anchor_checkpoint(history[-1]), anchor)
    yield make, sign
    for w in opened: w.close()

def test_extends_and_repeats(env):
    make, sign = env; w = make(); one = chain('a'); three = chain('b', 'c', start=one)
    first = w.witness(sign(one), one)
    assert w.witness(sign(one), one) == first
    assert w.witness(sign(three), three[1:]).sequence == 3

def test_refuses_fork_and_rollback_after_restart(env):
    make, sign = env; history = chain('a', 'b'); make().witness(sign(history), history)
    w = make()
    for bad in (chain('a', 'c'),           # same sequence, other root
                chain('a'),                # rollback
                chain('d', 'e', 'f')):     # longer history that does not extend ours
        with pytest.raises(WitnessRefusal): w.witness(sign(bad), bad)
    good = chain('c', start=history)
    assert w.witness(sign(good), good).sequence == 3

def test_refusal_does_not_advance(env):
    make, sign = env; w = make(); history = chain('a', 'b', 'c')
    with pytest.raises(WitnessRefusal): w.witness(sign(history), (history[0], history[2]))
    with pytest.raises(WitnessRefusal): w.witness(sign(history), history[:2])
    tampered = (history[0], replace(history[1], graph_root='f' * 64), history[2])
    with pytest.raises(WitnessRefusal): w.witness(sign(history), tampered)
    assert w.witness(sign(history), history).sequence == 3
