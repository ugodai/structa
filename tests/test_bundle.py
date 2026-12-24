import runpy
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from structa import *
from structa.evidence import bundle as B

EXAMPLE = runpy.run_path(str(Path(__file__).parents[1] / 'examples' / 'end_to_end.py'))

@pytest.fixture
def env(tmp_path):
    e = EXAMPLE
    cp, pub = e['cp'], e['public']
    anchor = Ed25519PrivateKey.generate(); ws = {w: Ed25519PrivateKey.generate() for w in ('w1', 'w2')}
    store, snapshot, manifest = e['build_graph'](tmp_path / 'dag')
    record = SQLiteAnchorStore(tmp_path / 'a.db').append('g', manifest)
    signed = cp.sign_anchor_checkpoint(cp.create_anchor_checkpoint(record), anchor)
    trust = cp.AnchorTrustStore.from_public_keys([pub(anchor)])
    receipts = tuple(create_graph_receipt(signed, trust, w, k) for w, k in ws.items())
    data = build_evidence_bundle(store, snapshot, manifest, signed, receipts)
    return data, trust, {w: pub(k) for w, k in ws.items()}

def test_valid_bundle(env):
    data, trust, keys = env
    result = verify_evidence_bundle(data, trust, keys, 2)
    assert result.valid and len(result.nodes) == 3 and result.checkpoint.graph_id == 'g'

def test_every_byte_is_covered(env):
    data, trust, keys = env
    for i in range(len(data)):
        bad = data[:i] + bytes((data[i] ^ 1,)) + data[i + 1:]
        result = verify_evidence_bundle(bad, trust, keys, 2)
        assert not result.valid and not result.nodes, i

@pytest.mark.parametrize('change,error', [
    (lambda nodes: nodes[1:], 'missing'),
    (lambda nodes: nodes + [Atom.create('extra', 1).encoded], None),
    (lambda nodes: nodes[::-1], 'ordered'),
    (lambda nodes: nodes + nodes[:1], 'ordered')])
def test_node_set_must_be_exact(env, change, error):
    data, trust, keys = env
    *head, receipts, nodes = B._split(data)
    result = verify_evidence_bundle(B._encode(*head, receipts, change(nodes)), trust, keys, 2)
    assert not result.valid and (error is None or error in result.errors[0])

def test_trust_is_required(env):
    data, trust, keys = env
    assert not verify_evidence_bundle(data, trust, keys, 3).valid
    assert not verify_evidence_bundle(data, trust, {}, 1).valid
    assert not verify_evidence_bundle(data, type(trust).from_public_keys([]), keys, 1).valid
