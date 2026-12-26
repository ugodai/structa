import pytest
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import *
from structa.dag.encoding import CanonicalEncodingError
from structa.evidence.gossip import AnchorAnnouncement, GossipBatch, create_anchor_announcement, verify_announcement
from structa.evidence import link as L
from structa.anchoring.witness_receipts import WitnessReceipt

def pub(k): return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

@pytest.fixture
def links(tmp_path):
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ta, tb = InMemoryTransport.pair(2)
    sa, sb = SPCPReplayStore(tmp_path / 'a.db'), SPCPReplayStore(tmp_path / 'b.db')
    i = LinkInitiator(ta, Initiator('alice', 'bob', a, pub(b), sa))
    r = LinkResponder(tb, Responder('bob', b, {'alice': pub(a)}, sb))
    i.start(); r.accept(); alice = i.finish()
    yield alice, r.finish(), tb
    sa.close(); sb.close()

def batch():
    key = Ed25519PrivateKey.generate(); h = 'ab' * 32
    receipt = WitnessReceipt('w1', h, h, 1, 1, h, '00' * 32, h, b's' * 64)
    return GossipBatch((create_anchor_announcement(receipt, key),), (receipt,)), key

def test_gossip_over_secure_link(links):
    alice, bob, inbox = links
    sent, key = batch()
    alice.send(MessageKind.GOSSIP, encode_gossip_batch(sent))
    assert b'w1' not in inbox._inbox[0]
    kind, data = bob.receive()
    got = decode_gossip_batch(data)
    assert kind is MessageKind.GOSSIP and got == sent
    assert verify_announcement(got.announcements[0], {'w1': pub(key)})
    bob.send(MessageKind.ACK, b'')
    assert alice.receive() == (MessageKind.ACK, b'')

def test_payload_larger_than_one_mebibyte_is_chunked(links):
    alice, bob, inbox = links
    payload = b'x' * ((1 << 20) + 12345)
    alice.send(MessageKind.SNAPSHOT, payload)
    assert len(inbox._inbox) > 1
    assert all(len(frame) <= (1 << 20) + 256 for frame in inbox._inbox)
    assert bob.receive() == (MessageKind.SNAPSHOT, payload)

def test_chunk_payload_bound_and_exact_boundaries(links):
    alice, bob, inbox = links
    direct = b'd' * ((1 << 20) - 1)
    alice.send(MessageKind.GOSSIP, direct)
    assert len(inbox._inbox) == 1
    assert bob.receive()[1] == direct

    with pytest.raises(FrameError):
        alice.send(MessageKind.GOSSIP, b'x' * (L.MAX_CHUNKED_PAYLOAD + 1))

def test_rejects_malformed_chunk_metadata(links):
    alice, bob, _ = links
    total = L.MAX_CHUNK_PAYLOAD * 2
    transfer_id = b't' * 16
    bad_count = L.CHUNK_HEADER.pack(
        transfer_id, int(MessageKind.SNAPSHOT), 0, 1, total)
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + bad_count + b'x' * L.MAX_CHUNK_PAYLOAD)
    with pytest.raises(SPCPError, match='invalid chunk metadata'):
        bob.receive()

def test_rejects_wrong_chunk_size(links):
    alice, bob, _ = links
    total = L.MAX_CHUNK_PAYLOAD * 2
    transfer_id = b's' * 16
    header = L.CHUNK_HEADER.pack(
        transfer_id, int(MessageKind.SNAPSHOT), 0, 2, total)
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + header + b'x')
    with pytest.raises(SPCPError, match='chunk exceeds configured maximum'):
        bob.receive()

def test_duplicate_chunk_is_rejected(links):
    alice, bob, _ = links
    total = L.MAX_CHUNK_PAYLOAD * 2
    transfer_id = b'd' * 16
    header = L.CHUNK_HEADER.pack(
        transfer_id, int(MessageKind.SNAPSHOT), 0, 2, total)
    chunk = b'x' * L.MAX_CHUNK_PAYLOAD
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + header + chunk)
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + header + chunk)
    with pytest.raises(SPCPError, match='duplicate chunk'):
        bob.receive()

def test_chunk_transfer_limit_is_enforced(links):
    alice, bob, _ = links
    for i in range(L.MAX_INCOMPLETE_CHUNK_TRANSFERS):
        bob._incoming_chunks[(b'i' + i.to_bytes(15, 'big'))] = (
            MessageKind.SNAPSHOT, 2, L.MAX_CHUNK_PAYLOAD * 2,
            [b'', b''], time.monotonic())
    transfer_id = b'z' * 16
    total = L.MAX_CHUNK_PAYLOAD * 2
    header = L.CHUNK_HEADER.pack(
        transfer_id, int(MessageKind.SNAPSHOT), 0, 2, total)
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + header +
                       b'x' * L.MAX_CHUNK_PAYLOAD)
    with pytest.raises(SPCPError, match='too many incomplete'):
        bob.receive()

def test_expired_chunk_transfer_is_pruned(links):
    alice, bob, _ = links
    transfer_id = b'e' * 16
    total = L.MAX_CHUNK_PAYLOAD * 2
    bob._incoming_chunks[b'e' * 16] = (
        MessageKind.SNAPSHOT, 2, total,
        [b'', b''], time.monotonic() - L.CHUNK_TRANSFER_TIMEOUT_SECONDS - 1)
    first = L.CHUNK_HEADER.pack(
        transfer_id, int(MessageKind.SNAPSHOT), 0, 2, total)
    second = L.CHUNK_HEADER.pack(
        transfer_id, int(MessageKind.SNAPSHOT), 1, 2, total)
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + first +
                       b'a' * L.MAX_CHUNK_PAYLOAD)
    alice._send_sealed(bytes((MessageKind.CHUNK,)) + second +
                       b'b' * L.MAX_CHUNK_PAYLOAD)
    payload = b'a' * L.MAX_CHUNK_PAYLOAD + b'b' * L.MAX_CHUNK_PAYLOAD
    assert bob.receive() == (MessageKind.SNAPSHOT, payload)


def test_tampered_and_replayed_frames_rejected(links):
    alice, bob, inbox = links
    alice.send(MessageKind.GOSSIP, b'x')
    good = inbox._inbox.popleft()
    inbox._inbox.append(good[:-1] + bytes((good[-1] ^ 1,)))
    with pytest.raises(SPCPAuthenticationError): bob.receive()
    inbox._inbox.append(good); assert bob.receive()[1] == b'x'
    inbox._inbox.append(good)
    with pytest.raises(SPCPReplay): bob.receive()

def test_plaintext_frame_rejected(links):
    _, bob, inbox = links
    inbox._inbox.append(encode_frame(Frame(MessageKind.GOSSIP, b'x')))
    with pytest.raises(FrameError): bob.receive()

def test_send_failure_closes_link(links):
    alice, *_ = links
    alice.send(MessageKind.ACK, b''); alice.send(MessageKind.ACK, b'')
    with pytest.raises(BackpressureExceeded): alice.send(MessageKind.ACK, b'')
    with pytest.raises(SPCPStateError): alice.send(MessageKind.ACK, b'')

def test_codec_is_strict():
    data = encode_gossip_batch(batch()[0])
    for bad in (data[:-1], data + b'\0', b'x' + data[1:]):
        with pytest.raises(CanonicalEncodingError): decode_gossip_batch(bad)
