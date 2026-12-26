"""Witness receipts for an anchored graph root, separate from governance receipts.

A witness signs only a checkpoint already signed by an anchor key it trusts.
This module keeps no state: it does not stop a witness from signing two roots
for one sequence, but verification reports it when both receipts are presented.
"""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..dag.encoding import CanonicalEncodingError, u
from .anchor_store import _digest
from .checkpoints import (
    AnchorCheckpoint,
    AnchorTrustStore,
    SignedAnchorCheckpoint,
    verify_anchor_checkpoint,
    verify_signed_anchor_checkpoint,
)

GRAPH_RECEIPT_DOMAIN = b'STRUCTA-GRAPH-WITNESS-RECEIPT-v2\0'

@dataclass(frozen=True, slots=True)
class GraphReceipt:
    witness_id: str
    graph_id: str
    sequence: int
    record_hash: str
    graph_root: str
    snapshot_hash: str
    checkpoint_hash: str
    signature: bytes

@dataclass(frozen=True, slots=True)
class GraphReceiptVerification:
    valid: bool
    accepted_witnesses: tuple[str, ...]
    rejected_witnesses: tuple[str, ...]
    conflicting_witnesses: tuple[str, ...]
    errors: tuple[str, ...]
    # receipts dropped for an unknown witness or bad signature; evidence of nothing
    invalid_receipts: int = 0

def _text(s):
    data = s.encode('utf-8')
    return u(len(data), 16) + data

def _message(r):
    return (GRAPH_RECEIPT_DOMAIN + _text(r.witness_id) + _text(r.graph_id) + u(r.sequence, 64) +
            _digest(r.record_hash) + _digest(r.graph_root) + _digest(r.snapshot_hash) +
            _digest(r.checkpoint_hash))

def create_graph_receipt(signed: SignedAnchorCheckpoint, anchor_trust: AnchorTrustStore,
                         witness_id: str, private_key: Ed25519PrivateKey) -> GraphReceipt:
    if not verify_signed_anchor_checkpoint(signed, anchor_trust): raise ValueError('untrusted checkpoint')
    if not witness_id: raise ValueError('invalid witness ID')
    c = signed.checkpoint
    fields = (witness_id, c.graph_id, c.sequence, c.record_hash, c.graph_root, c.snapshot_hash,
              c.checkpoint_hash)
    return GraphReceipt(*fields, private_key.sign(_message(GraphReceipt(*fields, b''))))

def verify_graph_receipts(checkpoint: AnchorCheckpoint, receipts: tuple[GraphReceipt, ...],
                          trusted_witness_keys: dict[str, bytes], minimum_witnesses: int = 1) -> GraphReceiptVerification:
    """Does not check the anchor signature on the checkpoint; verify that separately."""
    if minimum_witnesses < 1 or not verify_anchor_checkpoint(checkpoint):
        return GraphReceiptVerification(False, (), (), (), ('invalid threshold or checkpoint',))
    expected = (checkpoint.record_hash, checkpoint.graph_root, checkpoint.snapshot_hash)
    accepted, unrelated, conflicting, invalid_ids = set(), set(), set(), set()
    invalid = 0
    for r in receipts:
        try:
            Ed25519PublicKey.from_public_bytes(trusted_witness_keys[r.witness_id]).verify(r.signature, _message(r))
        except (KeyError, ValueError, InvalidSignature):
            invalid += 1; invalid_ids.add(r.witness_id); continue
        if (r.graph_id, r.sequence) != (checkpoint.graph_id, checkpoint.sequence):
            unrelated.add(r.witness_id)
        elif (r.record_hash, r.graph_root, r.snapshot_hash) != expected:
            conflicting.add(r.witness_id)
        elif r.checkpoint_hash != checkpoint.checkpoint_hash:
            unrelated.add(r.witness_id)  # same graph state, signed for another context
        else:
            accepted.add(r.witness_id)
    # an ID is rejected for a signed but unrelated receipt, or for having nothing validly signed
    rejected = unrelated | (invalid_ids - accepted - conflicting)
    accepted -= conflicting | unrelated
    errors = []
    if unrelated: errors.append('unrelated receipt')
    if conflicting: errors.append('witness signed a different root for this sequence')
    if len(accepted) < minimum_witnesses: errors.append('witness threshold not met')
    return GraphReceiptVerification(not errors, tuple(sorted(accepted)), tuple(sorted(rejected)),
                                    tuple(sorted(conflicting)), tuple(errors), invalid)

def encode_graph_receipt(r: GraphReceipt) -> bytes:
    if len(r.signature) != 64: raise CanonicalEncodingError('signature must be 64 bytes')
    return _message(r) + r.signature

def decode_graph_receipt(data: bytes) -> GraphReceipt:
    """Strict decoding; does not verify the signature."""
    try:
        if not data.startswith(GRAPH_RECEIPT_DOMAIN): raise ValueError
        pos = len(GRAPH_RECEIPT_DOMAIN)
        def take(n):
            nonlocal pos
            if pos + n > len(data): raise ValueError
            pos += n
            return data[pos - n:pos]
        def text(): return take(int.from_bytes(take(2), 'big')).decode('utf-8')
        r = GraphReceipt(text(), text(), int.from_bytes(take(8), 'big'),
                         take(32).hex(), take(32).hex(), take(32).hex(), take(32).hex(), take(64))
        if pos != len(data): raise ValueError
    except ValueError as e: raise CanonicalEncodingError('invalid graph receipt') from e
    return r
