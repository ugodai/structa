"""SPCP over a message transport.

The message kind travels inside the encrypted payload. A link authenticates the
peer only: signatures on the evidence it carries still need their own checks.
"""
from __future__ import annotations

import os
import struct
import time

from .spcp import MAX_PAYLOAD, Initiator, Responder, SecureChannel, SPCPError
from .transport import Frame, FrameError, MessageKind, Transport, decode_frame, encode_frame

MAX_LINK_FRAME = MAX_PAYLOAD + 256
APPLICATION_KINDS = (MessageKind.GOSSIP, MessageKind.SNAPSHOT, MessageKind.DELTA, MessageKind.ACK)
CHUNK_HEADER = struct.Struct('!16sBIIQ')
MAX_CHUNK_PAYLOAD = MAX_PAYLOAD - 1 - CHUNK_HEADER.size
MAX_CHUNKED_PAYLOAD = 1 << 30
MAX_INCOMPLETE_CHUNK_TRANSFERS = 16
CHUNK_TRANSFER_TIMEOUT_SECONDS = 30.0
MAX_CHUNK_COUNT = (MAX_CHUNKED_PAYLOAD + MAX_CHUNK_PAYLOAD - 1) // MAX_CHUNK_PAYLOAD

def _send(transport, kind, payload):
    transport.send(encode_frame(Frame(kind, payload), MAX_LINK_FRAME))

def _receive(transport, kind):
    frame = decode_frame(transport.receive(), MAX_LINK_FRAME)
    if frame.kind is not kind: raise FrameError(f'expected {kind.name} frame')
    return frame.payload

class SecureLink:
    def __init__(self, transport: Transport, channel: SecureChannel):
        self.transport = transport; self.channel = channel
        self._incoming_chunks: dict[bytes, tuple[MessageKind, int, int, list[bytes], float]] = {}
    @property
    def peer_id(self) -> str: return self.channel.peer_id
    def send(self, kind: MessageKind, payload: bytes) -> None:
        if kind not in APPLICATION_KINDS: raise FrameError('not an application message kind')
        if not isinstance(payload, bytes): raise FrameError('payload must be bytes')
        if len(payload) > MAX_CHUNKED_PAYLOAD: raise FrameError('payload exceeds chunked message maximum')
        message = bytes((kind,)) + payload
        if len(message) <= MAX_PAYLOAD:
            self._send_sealed(message)
            return

        transfer_id = os.urandom(16)
        count = (len(payload) + MAX_CHUNK_PAYLOAD - 1) // MAX_CHUNK_PAYLOAD
        for index in range(count):
            start = index * MAX_CHUNK_PAYLOAD
            chunk = payload[start:start + MAX_CHUNK_PAYLOAD]
            header = CHUNK_HEADER.pack(transfer_id, int(kind), index, count, len(payload))
            self._send_sealed(bytes((MessageKind.CHUNK,)) + header + chunk)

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
    def close(self) -> None:
        self._incoming_chunks.clear()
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
