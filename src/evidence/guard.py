"""Admission control in front of the SPCP responder.

Checks run cheapest first, and nothing is stored or computed with public keys
for a hello that fails them:

1. size limit;
2. a stateless cookie proving the sender receives at its claimed address;
3. token buckets per source and overall;
4. a bounded number of unfinished handshakes, each with a lifetime.

This limits CPU and memory spent on handshakes. It does nothing against traffic
that saturates the network, and a flood from many real addresses can use up the
overall bucket and crowd out honest peers.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import os
import struct
import time
from collections import OrderedDict

COOKIE_SIZE = 8 + 32
COOKIE_DOMAIN = b'STRUCTA-SPCP-COOKIE-v1\0'

class HandshakeRefused(Exception):
    pass

class CookieRequired(Exception):
    def __init__(self, cookie: bytes):
        super().__init__('return the cookie to continue')
        self.cookie = cookie

class _Bucket:
    def __init__(self, burst, rate, now):
        self.tokens, self.burst, self.rate, self.at = float(burst), burst, rate, now

    def take(self, now) -> bool:
        self.tokens = min(self.burst, self.tokens + (now - self.at) * self.rate)
        self.at = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True

class HandshakeGuard:
    def __init__(self, *, require_cookie: bool = True, cookie_lifetime: float = 30.0,
                 source_burst: int = 5, source_rate: float = 1.0,
                 total_burst: int = 100, total_rate: float = 50.0,
                 max_sources: int = 4096, max_pending: int = 256,
                 pending_lifetime: float = 10.0, max_hello_bytes: int = 1024,
                 clock=time.monotonic):
        self._secret = os.urandom(32)
        self._clock = clock
        self.require_cookie, self.cookie_lifetime = require_cookie, cookie_lifetime
        self._source_limits = (source_burst, source_rate)
        self._total = _Bucket(total_burst, total_rate, clock())
        self._sources: OrderedDict[str, _Bucket] = OrderedDict()
        self.max_sources, self.max_pending = max_sources, max_pending
        self.pending_lifetime, self.max_hello_bytes = pending_lifetime, max_hello_bytes
        self._pending: dict[int, float] = {}
        self._ids = itertools.count(1)

    def _mac(self, stamp: bytes, source: str, hello: bytes) -> bytes:
        name = source.encode('utf-8')
        message = (COOKIE_DOMAIN + stamp + struct.pack('!I', len(name)) + name +
                   hashlib.sha256(hello).digest())
        return hmac.new(self._secret, message, hashlib.sha256).digest()

    def admit(self, source: str, hello: bytes, cookie: bytes | None = None) -> int:
        """Return a pending-handshake slot, or raise."""
        now = self._clock()
        if len(hello) > self.max_hello_bytes:
            raise HandshakeRefused('hello too large')
        if self.require_cookie:
            stamp = struct.pack('!d', now)
            fresh = stamp + self._mac(stamp, source, hello)
            if cookie is None or len(cookie) != COOKIE_SIZE:
                raise CookieRequired(fresh)
            issued, tag = cookie[:8], cookie[8:]
            if not hmac.compare_digest(tag, self._mac(issued, source, hello)):
                raise CookieRequired(fresh)
            if not 0 <= now - struct.unpack('!d', issued)[0] <= self.cookie_lifetime:
                raise CookieRequired(fresh)
        bucket = self._sources.pop(source, None) or _Bucket(*self._source_limits, now)
        self._sources[source] = bucket                  # most recently used last
        while len(self._sources) > self.max_sources:
            self._sources.popitem(last=False)
        if not bucket.take(now):
            raise HandshakeRefused('source rate limit')
        self._expire(now)
        if len(self._pending) >= self.max_pending:
            raise HandshakeRefused('too many unfinished handshakes')
        if not self._total.take(now):
            raise HandshakeRefused('overall rate limit')
        slot = next(self._ids)
        self._pending[slot] = now + self.pending_lifetime
        return slot

    def _expire(self, now) -> None:
        for slot in [s for s, end in self._pending.items() if end <= now]:
            del self._pending[slot]

    def is_pending(self, slot: int) -> bool:
        self._expire(self._clock())
        return slot in self._pending

    def release(self, slot: int) -> None:
        self._pending.pop(slot, None)

    @property
    def pending_count(self) -> int:
        self._expire(self._clock())
        return len(self._pending)
