import pytest
from structa.evidence.transport import *

def test_frame_roundtrip_all_message_kinds():
    for kind in MessageKind:
        frame=Frame(kind,b'payload')
        assert decode_frame(encode_frame(frame))==frame

def test_frame_rejects_corruption_and_oversize():
    encoded=encode_frame(Frame(MessageKind.DELTA,b'x'))
    with pytest.raises(FrameError): decode_frame(b'NOPE'+encoded[4:])
    with pytest.raises(FrameError): decode_frame(encoded[:-1])
    with pytest.raises(FrameError): encode_frame(Frame(MessageKind.GOSSIP,b'1234'),3)
    with pytest.raises(FrameError): decode_frame(encoded,0)
    bad=encoded[:4]+bytes((2,encoded[5]))+encoded[6:]
    with pytest.raises(FrameError): decode_frame(bad)
    bad=encoded[:5]+b'\xff'+encoded[6:]
    with pytest.raises(FrameError): decode_frame(bad)

def test_reserved_bits_and_unknown_kind_rejected():
    x=bytearray(encode_frame(Frame(MessageKind.ACK,b'')));x[6]=1
    with pytest.raises(FrameError):decode_frame(bytes(x))
    x=bytearray(encode_frame(Frame(MessageKind.ACK,b'')));x[5]=255
    with pytest.raises(FrameError):decode_frame(bytes(x))

def test_bounded_transport_and_backpressure():
    a,b=InMemoryTransport.pair(capacity=1)
    a.send(b'one')
    with pytest.raises(BackpressureExceeded):a.send(b'two')
    assert b.receive()==b'one'
    a.send(b'two');assert b.receive()==b'two'

def test_close_behavior():
    a,b=InMemoryTransport.pair()
    a.close()
    with pytest.raises(TransportClosed):a.send(b'x')
    with pytest.raises(TransportClosed):b.send(b'x')
    with pytest.raises(TransportClosed):a.receive()

def test_transport_protocol_is_structural():
    a,b=InMemoryTransport.pair()
    assert isinstance(a,Transport) and isinstance(b,Transport)
