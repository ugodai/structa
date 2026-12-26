import os
import pytest
from structa import *
from structa.evidence import link as L
from test_link import links          # fixture: capacity-2 transports

def drain(sender, receiver):
    """Alternate until one message arrives."""
    while True:
        try:
            return receiver.receive()
        except TransportError as e:
            if type(e) is not TransportError: raise
        sender.flush()

@pytest.mark.parametrize('mib', [3, 9])
def test_message_larger_than_the_queue_is_paused_not_lost(links, mib):
    alice, bob, inbox = links; payload = os.urandom(mib << 20)
    assert alice.send(MessageKind.SNAPSHOT, payload) is False and alice.pending
    assert len(inbox._inbox) == 2 and not alice.channel.closed
    assert drain(alice, bob) == (MessageKind.SNAPSHOT, payload)
    assert alice.flush() is True and not alice.pending
    assert alice.send(MessageKind.ACK, b'') is True
    assert bob.receive() == (MessageKind.ACK, b'')

def test_nothing_can_overtake_a_paused_message(links):
    alice, *_ = links
    alice.send(MessageKind.SNAPSHOT, bytes(3 << 20))
    with pytest.raises(FrameError): alice.send(MessageKind.ACK, b'')

@pytest.mark.parametrize('size', [1001, 2 << 20])
def test_receiver_limit(links, size):
    alice, bob, _ = links; bob.max_message_bytes = 1000
    alice.send(MessageKind.SNAPSHOT, bytes(size))
    with pytest.raises(TransferTooLarge): bob.receive()
    assert bob.channel.closed and not bob._incoming_chunks

def test_limit_covers_all_incomplete_transfers_together(links):
    alice, bob, _ = links; total = L.MAX_CHUNK_PAYLOAD * 2
    bob.max_message_bytes = total * 2 - 1
    for name in (b'a', b'b'):
        header = L.CHUNK_HEADER.pack(name * 16, int(MessageKind.SNAPSHOT), 0, 2, total)
        alice._send_sealed(bytes((MessageKind.CHUNK,)) + header + bytes(L.MAX_CHUNK_PAYLOAD))
    with pytest.raises(TransferTooLarge): bob.receive()
