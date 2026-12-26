"""Transport-neutral framing primitives for the StructA witness network.

This module defines an application-level frame contract and a bounded in-memory
adapter for deterministic tests. It deliberately provides no socket, peer
identity, trust, consensus, or evidence-validation behavior.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import IntEnum
from typing import Protocol, runtime_checkable

MAGIC = b'STRUCTAN'
PROTOCOL_VERSION = 1
HEADER_SIZE = len(MAGIC) + 8
DEFAULT_MAX_FRAME_SIZE = 1 << 20
# largest application message a receiver accepts unless told otherwise
DEFAULT_MAX_MESSAGE_SIZE = 64 << 20

class MessageKind(IntEnum):
    GOSSIP = 1
    SNAPSHOT = 2
    DELTA = 3
    ACK = 4
    HELLO = 5
    REPLY = 6
    FINAL = 7
    SECURE = 8
    CHUNK = 9
    COOKIE = 10
    HELLO_COOKIE = 11
    RAFT = 10

class TransportError(Exception): pass
class TransportClosed(TransportError): pass
class FrameError(TransportError): pass
class BackpressureExceeded(TransportError): pass

@dataclass(frozen=True, slots=True)
class Frame:
    kind: MessageKind
    payload: bytes
    version: int = PROTOCOL_VERSION

    def __post_init__(self):
        if not isinstance(self.kind, MessageKind): raise FrameError('unknown message kind')
        if self.version != PROTOCOL_VERSION: raise FrameError('unsupported protocol version')
        if not isinstance(self.payload, bytes): raise FrameError('payload must be bytes')


def encode_frame(frame: Frame, max_frame_size: int = DEFAULT_MAX_FRAME_SIZE) -> bytes:
    if len(frame.payload) > max_frame_size: raise FrameError('frame exceeds configured maximum')
    # Fixed header: magic[8], version[1], kind[1], reserved[2], payload length[4].
    return MAGIC + bytes((frame.version, int(frame.kind))) + b'\0\0' + len(frame.payload).to_bytes(4, 'big') + frame.payload


def decode_frame(data: bytes, max_frame_size: int = DEFAULT_MAX_FRAME_SIZE) -> Frame:
    if not isinstance(data, bytes) or len(data) < HEADER_SIZE: raise FrameError('truncated frame header')
    if data[:len(MAGIC)] != MAGIC: raise FrameError('invalid frame magic')
    version, kind, reserved = data[len(MAGIC)], data[len(MAGIC)+1], data[len(MAGIC)+2:len(MAGIC)+4]
    if version != PROTOCOL_VERSION: raise FrameError('unsupported protocol version')
    if reserved != b'\0\0': raise FrameError('reserved header bits must be zero')
    size = int.from_bytes(data[len(MAGIC)+4:HEADER_SIZE], 'big')
    if size > max_frame_size: raise FrameError('frame exceeds configured maximum')
    if len(data) != HEADER_SIZE + size: raise FrameError('frame length mismatch')
    try: message_kind = MessageKind(kind)
    except ValueError as exc: raise FrameError('unknown message kind') from exc
    return Frame(message_kind, data[HEADER_SIZE:], version)

@runtime_checkable
class Transport(Protocol):
    """Minimal message transport. Implementations must preserve message boundaries."""
    def send(self, data: bytes) -> None: ...
    def receive(self) -> bytes: ...
    def close(self) -> None: ...

class InMemoryTransport:
    """Bounded paired transport adapter; intended for tests and local composition."""
    def __init__(self, capacity: int = 64):
        if capacity < 1: raise ValueError('capacity must be positive')
        self.capacity = capacity
        self._inbox: deque[bytes] = deque()
        self._peer: InMemoryTransport | None = None
        self._closed = False

    @classmethod
    def pair(cls, capacity: int = 64) -> tuple['InMemoryTransport', 'InMemoryTransport']:
        a, b = cls(capacity), cls(capacity)
        a._peer, b._peer = b, a
        return a, b

    def send(self, data: bytes) -> None:
        if self._closed or self._peer is None or self._peer._closed: raise TransportClosed('transport endpoint closed')
        if not isinstance(data, bytes): raise TypeError('transport accepts bytes only')
        if len(self._peer._inbox) >= self._peer.capacity: raise BackpressureExceeded('peer receive queue is full')
        self._peer._inbox.append(data)

    def receive(self) -> bytes:
        if self._inbox: return self._inbox.popleft()
        if self._closed: raise TransportClosed('transport endpoint closed')
        raise TransportError('no message available')

    def close(self) -> None:
        self._closed = True
        self._inbox.clear()
