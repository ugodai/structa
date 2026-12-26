"""SPCP over a message transport.

The message kind travels inside the encrypted payload. A link authenticates the
peer only: signatures on the evidence it carries still need their own checks.
"""
from __future__ import annotations

import os
import struct
import time

from .guard import COOKIE_SIZE, CookieRequired, HandshakeGuard
from .spcp import MAX_PAYLOAD, Initiator, Responder, SecureChannel, SPCPError
from .transport import (
    DEFAULT_MAX_MESSAGE_SIZE,
    BackpressureExceeded,
    Frame,
    FrameError,
    MessageKind,
    Transport,
    decode_frame,
    encode_frame,
)

MAX_LINK_FRAME = MAX_PAYLOAD + 256
APPLICATION_KINDS = (MessageKind.GOSSIP, MessageKind.SNAPSHOT, MessageKind.DELTA, MessageKind.ACK)
CHUNK_HEADER = struct.Struct('!16sBIIQ')
MAX_CHUNK_PAYLOAD = MAX_PAYLOAD - 1 - CHUNK_HEADER.size
MAX_CHUNKED_PAYLOAD = 1 << 30
MAX_INCOMPLETE_CHUNK_TRANSFERS = 16
CHUNK_TRANSFER_TIMEOUT_SECONDS = 30.0
MAX_CHUNK_COUNT = (MAX_CHUNKED_PAYLOAD + MAX_CHUNK_PAYLOAD - 1) // MAX_CHUNK_PAYLOAD

class TransferTooLarge(SPCPError):
    """The peer announced more than this receiver is willing to buffer."""

def _send(transport, kind, payload):
    transport.send(encode_frame(Frame(kind, payload), MAX_LINK_FRAME))

def _receive(transport, kind):
    frame = decode_frame(transport.receive(), MAX_LINK_FRAME)
    if frame.kind is not kind: raise FrameError(f'expected {kind.name} frame')
    return frame.payload

class SecureLink:
    def __init__(self, transport: Transport, channel: SecureChannel,
                 max_message_bytes: int = DEFAULT_MAX_MESSAGE_SIZE):
        """max_message_bytes bounds one received message and also the total
        announced by all incomplete transfers together."""
        self.transport = transport; self.channel = channel
        self.max_message_bytes = max_message_bytes
        self._outgoing = None; self._frame = None
        self._incoming_chunks: dict[bytes, tuple[MessageKind, int, int, list[bytes], float]] = {}
    @property
    def peer_id(self) -> str: return self.channel.peer_id
    @property
    def pending(self) -> bool:
        """Part of the last message is still waiting for room in the transport."""
        return self._outgoing is not None

    def send(self, kind: MessageKind, payload: bytes) -> bool:
        """True once the transport holds the whole message. False means it is
        full: let the peer drain it, then call flush()."""
        if self.pending: raise FrameError('the previous message is still being sent')
        if kind not in APPLICATION_KINDS: raise FrameError('not an application message kind')
        if not isinstance(payload, bytes): raise FrameError('payload must be bytes')
        if len(payload) > MAX_CHUNKED_PAYLOAD: raise FrameError('payload exceeds chunked message maximum')
        self._outgoing = self._plaintexts(kind, payload)
        return self.flush()

    def _plaintexts(self, kind, payload):
        """Built one at a time, so a large message is not copied all at once."""
        message = bytes((kind,)) + payload
        if len(message) <= MAX_PAYLOAD:
            yield message
            return

        transfer_id = os.urandom(16)
        count = (len(payload) + MAX_CHUNK_PAYLOAD - 1) // MAX_CHUNK_PAYLOAD
        for index in range(count):
            start = index * MAX_CHUNK_PAYLOAD
            chunk = payload[start:start + MAX_CHUNK_PAYLOAD]
            header = CHUNK_HEADER.pack(transfer_id, int(kind), index, count, len(payload))
            yield bytes((MessageKind.CHUNK,)) + header + chunk

    def flush(self) -> bool:
        """Continue a paused send. A sealed frame that did not fit is kept and
        offered again, so SPCP's strict counter order holds."""
        while self._outgoing is not None:
            try:
                if self._frame is None:
                    plaintext = next(self._outgoing, None)
                    if plaintext is None:
                        self._outgoing = None
                        break
                    sealed = self.channel.encrypt(plaintext)
                    self._frame = encode_frame(Frame(MessageKind.SECURE, sealed), MAX_LINK_FRAME)
                self.transport.send(self._frame)
            except BackpressureExceeded:
                return False
            except Exception:
                self.close(); raise
            self._frame = None
        return True

    def _send_sealed(self, plaintext: bytes) -> None:
        try:
            sealed = self.channel.encrypt(plaintext)
            _send(self.transport, MessageKind.SECURE, sealed)
        except Exception:
            # A reserved send counter or partial transfer cannot be replayed. The link
            # must be closed rather than permitting the sequence to continue.
            self.close(); raise
    def receive(self) -> tuple[MessageKind, bytes]:
        while True:
            plaintext = self.channel.decrypt(_receive(self.transport, MessageKind.SECURE))
            if not plaintext: raise SPCPError('invalid inner message kind')
            kind = plaintext[0]
            if kind in APPLICATION_KINDS:
                if len(plaintext) - 1 > self.max_message_bytes:
                    self._refuse(len(plaintext) - 1)
                return MessageKind(kind), plaintext[1:]
            if kind != MessageKind.CHUNK:
                raise SPCPError('invalid inner message kind')

            body = plaintext[1:]
            if len(body) < CHUNK_HEADER.size:
                raise SPCPError('truncated chunk header')
            transfer_id, original, index, count, total = CHUNK_HEADER.unpack(body[:CHUNK_HEADER.size])
            chunk = body[CHUNK_HEADER.size:]
            try:
                original_kind = MessageKind(original)
            except ValueError as exc:
                raise SPCPError('invalid chunked message kind') from exc
            if original_kind not in APPLICATION_KINDS:
                raise SPCPError('invalid chunked message kind')
            if total > MAX_CHUNKED_PAYLOAD or total <= MAX_PAYLOAD - 1:
                raise SPCPError('invalid chunked message size')
            expected_count = (total + MAX_CHUNK_PAYLOAD - 1) // MAX_CHUNK_PAYLOAD
            if (count < 2 or count != expected_count or count > MAX_CHUNK_COUNT or
                    index >= count):
                raise SPCPError('invalid chunk metadata')
            expected_chunk_size = min(MAX_CHUNK_PAYLOAD, total - index * MAX_CHUNK_PAYLOAD)
            if len(chunk) != expected_chunk_size:
                raise SPCPError('chunk exceeds configured maximum')

            now = time.monotonic()
            stale = [transfer for transfer, state in self._incoming_chunks.items()
                     if now - state[4] > CHUNK_TRANSFER_TIMEOUT_SECONDS]
            for transfer in stale:
                del self._incoming_chunks[transfer]
            in_flight = self._incoming_chunks.get(transfer_id)
            if in_flight is None:
                # decided on the first chunk, before anything is buffered
                announced = total + sum(state[2] for state in self._incoming_chunks.values())
                if announced > self.max_message_bytes:
                    self._refuse(announced)
                if len(self._incoming_chunks) >= MAX_INCOMPLETE_CHUNK_TRANSFERS:
                    raise SPCPError('too many incomplete chunk transfers')
                in_flight = (original_kind, count, total, [b'' for _ in range(count)], now)
                self._incoming_chunks[transfer_id] = in_flight
            kind_value, expected_count, expected_total, parts, _ = in_flight
            if kind_value != original_kind or expected_count != count or expected_total != total:
                raise SPCPError('inconsistent chunk metadata')
            if parts[index]:
                raise SPCPError('duplicate chunk')
            parts[index] = chunk
            self._incoming_chunks[transfer_id] = (
                original_kind, count, total, parts, now)

            if any(not part for part in parts):
                continue
            payload = b''.join(parts)
            del self._incoming_chunks[transfer_id]
            if len(payload) != total:
                raise SPCPError('chunked message length mismatch')
            return original_kind, payload
    def _refuse(self, size: int) -> None:
        self.close()   # the remaining chunks would keep arriving
        raise TransferTooLarge(f'{size} bytes exceed the limit of {self.max_message_bytes}')

    def close(self) -> None:
        self._outgoing = None; self._frame = None
        self._incoming_chunks.clear()
        self.channel.close(); self.transport.close()

class LinkInitiator:
    def __init__(self, transport: Transport, handshake: Initiator,
                 max_message_bytes: int = DEFAULT_MAX_MESSAGE_SIZE):
        self.transport = transport; self.handshake = handshake
        self.max_message_bytes = max_message_bytes
        self._hello = None; self._retried = False
    def start(self) -> None:
        self._hello = self.handshake.start()
        _send(self.transport, MessageKind.HELLO, self._hello)
    def finish(self) -> SecureLink | None:
        """None means a guarded responder asked for a cookie: it has been sent
        back, so call finish() again for the reply."""
        frame = decode_frame(self.transport.receive(), MAX_LINK_FRAME)
        if frame.kind is MessageKind.COOKIE:
            if self._retried or self._hello is None or len(frame.payload) != COOKIE_SIZE:
                raise FrameError('unexpected cookie')
            self._retried = True
            _send(self.transport, MessageKind.HELLO_COOKIE, frame.payload + self._hello)
            return None
        if frame.kind is not MessageKind.REPLY: raise FrameError('expected REPLY frame')
        final, channel = self.handshake.finish(frame.payload)
        _send(self.transport, MessageKind.FINAL, final)
        return SecureLink(self.transport, channel, self.max_message_bytes)

class LinkResponder:
    """Without a guard every hello costs a key agreement and a signature. With
    one, pass `source`: the peer's network address as the transport sees it."""
    def __init__(self, transport: Transport, handshake: Responder,
                 max_message_bytes: int = DEFAULT_MAX_MESSAGE_SIZE,
                 guard: HandshakeGuard | None = None, source: str | None = None):
        if guard is not None and not source: raise ValueError('a guard needs the source address')
        self.transport = transport; self.handshake = handshake
        self.max_message_bytes = max_message_bytes
        self.guard = guard; self.source = source
        self._pending = None; self._slot = None

    def accept(self) -> bool:
        """True once a reply was sent; False if only a cookie challenge was.
        Raises HandshakeRefused when the guard drops the hello."""
        frame = decode_frame(self.transport.receive(), MAX_LINK_FRAME)
        cookie, hello = None, frame.payload
        if frame.kind is MessageKind.HELLO_COOKIE and self.guard is not None:
            cookie, hello = hello[:COOKIE_SIZE], hello[COOKIE_SIZE:]
        elif frame.kind is not MessageKind.HELLO:
            raise FrameError('expected HELLO frame')
        if self.guard is not None:
            try:
                self._slot = self.guard.admit(self.source, hello, cookie)
            except CookieRequired as challenge:
                _send(self.transport, MessageKind.COOKIE, challenge.cookie)
                return False
        try:
            reply, self._pending = self.handshake.respond(hello)
        except Exception:
            self._release()
            raise
        _send(self.transport, MessageKind.REPLY, reply)
        return True

    def finish(self) -> SecureLink:
        if self._pending is None: raise SPCPError('no handshake in progress')
        if self.guard is not None and not self.guard.is_pending(self._slot):
            self._pending = None
            raise SPCPError('handshake expired')
        channel = self._pending.finish(_receive(self.transport, MessageKind.FINAL))
        self._pending = None
        self._release()
        return SecureLink(self.transport, channel, self.max_message_bytes)

    def _release(self) -> None:
        if self.guard is not None and self._slot is not None:
            self.guard.release(self._slot)
            self._slot = None
