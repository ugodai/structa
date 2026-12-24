"""SPCP over a message transport.

The message kind travels inside the encrypted payload. A link authenticates the
peer only: signatures on the evidence it carries still need their own checks.
"""
from __future__ import annotations
from .spcp import Initiator, Responder, SecureChannel, SPCPError, MAX_PAYLOAD
from .transport import Frame, FrameError, MessageKind, Transport, encode_frame, decode_frame

MAX_LINK_FRAME = MAX_PAYLOAD + 256
APPLICATION_KINDS = (MessageKind.GOSSIP, MessageKind.SNAPSHOT, MessageKind.DELTA, MessageKind.ACK)

def _send(transport, kind, payload):
    transport.send(encode_frame(Frame(kind, payload), MAX_LINK_FRAME))

def _receive(transport, kind):
    frame = decode_frame(transport.receive(), MAX_LINK_FRAME)
    if frame.kind is not kind: raise FrameError(f'expected {kind.name} frame')
    return frame.payload

class SecureLink:
    def __init__(self, transport: Transport, channel: SecureChannel):
        self.transport = transport; self.channel = channel
    @property
    def peer_id(self) -> str: return self.channel.peer_id
    def send(self, kind: MessageKind, payload: bytes) -> None:
        if kind not in APPLICATION_KINDS: raise FrameError('not an application message kind')
        sealed = self.channel.encrypt(bytes((kind,)) + payload)
        try: _send(self.transport, MessageKind.SECURE, sealed)
        except Exception:
            # the counter is spent and SPCP requires strict order: the link cannot continue
            self.close(); raise
    def receive(self) -> tuple[MessageKind, bytes]:
        plaintext = self.channel.decrypt(_receive(self.transport, MessageKind.SECURE))
        if not plaintext or plaintext[0] not in APPLICATION_KINDS: raise SPCPError('invalid inner message kind')
        return MessageKind(plaintext[0]), plaintext[1:]
    def close(self) -> None:
        self.channel.close(); self.transport.close()

class LinkInitiator:
    def __init__(self, transport: Transport, handshake: Initiator):
        self.transport = transport; self.handshake = handshake
    def start(self) -> None:
        _send(self.transport, MessageKind.HELLO, self.handshake.start())
    def finish(self) -> SecureLink:
        final, channel = self.handshake.finish(_receive(self.transport, MessageKind.REPLY))
        _send(self.transport, MessageKind.FINAL, final)
        return SecureLink(self.transport, channel)

class LinkResponder:
    def __init__(self, transport: Transport, handshake: Responder):
        self.transport = transport; self.handshake = handshake; self._pending = None
    def accept(self) -> None:
        reply, self._pending = self.handshake.respond(_receive(self.transport, MessageKind.HELLO))
        _send(self.transport, MessageKind.REPLY, reply)
    def finish(self) -> SecureLink:
        if self._pending is None: raise SPCPError('no handshake in progress')
        return SecureLink(self.transport, self._pending.finish(_receive(self.transport, MessageKind.FINAL)))
