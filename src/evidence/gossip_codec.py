"""Strict canonical byte encoding for GossipBatch. Decoding does not verify signatures."""
from __future__ import annotations

from ..anchoring.anchor_store import _digest
from ..anchoring.witness_receipts import WitnessReceipt
from ..dag.encoding import CanonicalEncodingError, u
from .gossip import AnchorAnnouncement, GossipBatch

MAGIC = b'STRUCTA-GOSSIP-BATCH\0\x01'

def _text(s):
    data = s.encode('utf-8')
    return u(len(data), 16) + data

def _signature(s):
    if not isinstance(s, bytes) or len(s) != 64: raise CanonicalEncodingError('signature must be 64 bytes')
    return s

def encode_gossip_batch(batch: GossipBatch) -> bytes:
    out = [MAGIC, u(len(batch.announcements), 16)]
    for a in batch.announcements:
        out += [_text(a.witness_id), u(a.sequence, 64), _digest(a.history_commitment), _digest(a.genesis_commitment),
                _digest(a.previous_anchor_hash), _digest(a.anchor_hash), _signature(a.signature)]
    out.append(u(len(batch.receipts), 16))
    for r in batch.receipts:
        out += [_text(r.witness_id), _digest(r.history_commitment), _digest(r.genesis_commitment), u(r.policy_count, 32),
                u(r.latest_sequence, 64), _digest(r.latest_policy_commitment), _digest(r.previous_anchor_hash),
                _digest(r.observed_anchor_hash), _signature(r.signature)]
    return b''.join(out)

def decode_gossip_batch(data: bytes) -> GossipBatch:
    if not isinstance(data, bytes) or not data.startswith(MAGIC): raise CanonicalEncodingError('unsupported gossip encoding')
    pos = len(MAGIC)
    def take(n):
        nonlocal pos
        if pos + n > len(data): raise CanonicalEncodingError('truncated gossip batch')
        pos += n
        return data[pos - n:pos]
    def num(bits): return int.from_bytes(take(bits // 8), 'big')
    def text():
        try: return take(num(16)).decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError('invalid text') from e
    def digest(): return take(32).hex()
    announcements = tuple(AnchorAnnouncement(text(), num(64), digest(), digest(), digest(), digest(), take(64))
                          for _ in range(num(16)))
    receipts = tuple(WitnessReceipt(text(), digest(), digest(), num(32), num(64), digest(), digest(), digest(), take(64))
                     for _ in range(num(16)))
    if pos != len(data): raise CanonicalEncodingError('trailing gossip bytes')
    return GossipBatch(announcements, receipts)
