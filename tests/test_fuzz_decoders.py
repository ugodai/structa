"""Every decoder that reads untrusted bytes may only fail with its documented errors."""
import os
import runpy
from pathlib import Path
import pytest
from hypothesis import given, settings, strategies as st
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from structa import *
from structa.anchoring.graph_receipts import decode_graph_receipt
from structa.evidence.spcp import SecureFrame, _decode_hello
from structa.witness.graph_integrity import decode_graph_snapshot, decode_integrity_manifest
from structa.anchoring.checkpoints import decode_anchor_checkpoint, decode_signed_anchor_checkpoint
from structa.dag.verify import validate_node_encoding
from structa.anchoring.witness_receipts import WitnessReceipt
from structa.evidence.gossip import GossipBatch, create_anchor_announcement

EXAMPLE = runpy.run_path(str(Path(__file__).parents[1] / 'examples' / 'end_to_end.py'))
EXPECTED = (ValueError, SPCPError, TransportError)     # CanonicalEncodingError is a ValueError
SETTINGS = settings(max_examples=int(os.environ.get('STRUCTA_EXAMPLES', 150)), deadline=None,
                    derandomize=not os.environ.get('STRUCTA_EXAMPLES'))

DECODERS = [decode_frame, SecureFrame.decode, _decode_hello, decode_gossip_batch, decode_quotient_claim,
            decode_graph_receipt, decode_anchor_checkpoint, decode_signed_anchor_checkpoint,
            decode_graph_snapshot, decode_integrity_manifest, validate_node_encoding]

def valid_inputs():
    """Real encodings to mutate: random bytes alone rarely pass the magic number."""
    a, b = Atom.create('t', {'x': [1, 'y', None]}), Atom.create('t', 2)
    claim = QuotientClaim((('v', ((a.digest, b.digest),)),), (('f', ((a.digest, a.digest, b.digest),)),))
    store, snapshot, manifest, _ = EXAMPLE['build_graph'](Path(__import__('tempfile').mkdtemp()))
    cp = EXAMPLE['cp']
    from structa.witness.graph_integrity import encode_graph_snapshot, encode_integrity_manifest
    key = Ed25519PrivateKey.generate(); h = 'ab' * 32
    record = SQLiteAnchorStore(Path(__import__('tempfile').mkdtemp()) / 'a.db').append('g', manifest)
    context = CheckpointContext(bytes(32), bytes(32), 1, bytes(32))
    signed = cp.sign_anchor_checkpoint(cp.create_anchor_checkpoint(record, context), key)
    trust = cp.AnchorTrustStore.from_public_keys([EXAMPLE['public'](key)])
    receipt = create_graph_receipt(signed, trust, 'w1', key)
    witness = WitnessReceipt('w1', h, h, 1, 1, h, '00' * 32, h, b's' * 64)
    batch = GossipBatch((create_anchor_announcement(witness, key),), (witness,))
    identity = Ed25519PrivateKey.generate()
    hello = Initiator('a', 'b', identity, EXAMPLE['public'](identity),
                      SPCPReplayStore(Path(__import__('tempfile').mkdtemp()) / 's.db')).start()
    sealed = SecureFrame(0x0200, 3, 1, 0, 0, 3, b'abc', bytes(16)).encode()
    return [encode_graph_receipt(receipt), cp.encode_signed_anchor_checkpoint(signed),
            cp.encode_anchor_checkpoint(signed.checkpoint), encode_gossip_batch(batch), hello, sealed,
            a.encoded, encode_quotient_claim(claim), encode_graph_snapshot(snapshot),
            encode_integrity_manifest(manifest), encode_frame(Frame(MessageKind.ACK, b'abc'))]

VALID = valid_inputs()

@st.composite
def mutated(draw):
    data = bytearray(draw(st.sampled_from(VALID)))
    for _ in range(draw(st.integers(1, 6))):
        at = draw(st.integers(0, max(0, len(data) - 1)))
        action = draw(st.sampled_from(['flip', 'cut', 'insert', 'huge']))
        if action == 'flip' and data: data[at] ^= draw(st.integers(1, 255))
        elif action == 'cut': del data[at:]
        elif action == 'insert': data[at:at] = draw(st.binary(max_size=8))
        else: data[at:at + 4] = b'\xff\xff\xff\xff'
    return bytes(data)

@pytest.mark.parametrize('decoder', DECODERS, ids=lambda f: f.__qualname__)
@SETTINGS
@given(data=st.one_of(st.binary(max_size=300), mutated()))
def test_decoder_fails_only_as_documented(decoder, data):
    try:
        decoder(data)
    except EXPECTED:
        pass

@SETTINGS
@given(data=st.one_of(st.binary(max_size=300), mutated()), magic=st.booleans())
def test_bundle_verification_never_raises(data, magic):
    from structa.evidence.bundle import MAGIC
    result = verify_evidence_bundle(MAGIC + data if magic else data, None, {},
        QuotientPolicy(lambda b: {}, (), policy_id='p'), BundleExpectation('g', 1, bytes(32)))
    assert not result.valid
