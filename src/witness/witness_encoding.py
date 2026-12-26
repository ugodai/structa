"""Canonical binary encoding and domain-separated hashes for rewrite witnesses."""
from __future__ import annotations

import hashlib

from ..dag.encoding import CanonicalEncodingError, enc, raw, u
from .rewrite_witness import RewriteWitness

MAGIC = b"STRUCTA-REWRITE-WITNESS\0"
VERSION = 2
WITNESS_DOMAIN = b"STRUCTA-REWRITE-WITNESS-HASH-v1\0"
TRANSITION_DOMAIN = b"STRUCTA-WITNESSED-TRANSITION-v1\0"

def _blob(value: bytes) -> bytes:
    return u(len(value), 32) + value

def _partition_bytes(partition) -> bytes:
    blocks = []
    for block in partition:
        members = sorted(enc(x) for x in block)
        blocks.append(u(len(members), 32) + b"".join(_blob(x) for x in members))
    blocks.sort()
    return u(len(blocks), 32) + b"".join(_blob(x) for x in blocks)

def encode_rewrite_witness(witness: RewriteWitness) -> bytes:
    """Encode semantic witness fields independent of block/member ordering."""
    system, operation, rationale = raw(witness.system), raw(witness.operation), raw(witness.rationale)
    affected = sorted(enc(x) for x in witness.affected_relata)
    if not isinstance(witness.claim_digest, bytes) or len(witness.claim_digest) not in (0, 32):
        raise CanonicalEncodingError("claim digest must be empty or 32 bytes")
    return (MAGIC + u(VERSION, 16) + _blob(system) + _blob(operation)
            + _blob(_partition_bytes(witness.before))
            + _blob(_partition_bytes(witness.after))
            + u(len(affected), 32) + b"".join(_blob(x) for x in affected)
            + _blob(rationale) + _blob(witness.claim_digest))

def rewrite_witness_hash(witness: RewriteWitness) -> bytes:
    return hashlib.sha256(WITNESS_DOMAIN + encode_rewrite_witness(witness)).digest()

def _commitment_bytes(value: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise CanonicalEncodingError("endpoint commitment must be 64-char SHA-256 hex")
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise CanonicalEncodingError("endpoint commitment must be hexadecimal") from exc
    if len(result) != 32:
        raise CanonicalEncodingError("endpoint commitment must encode 32 bytes")
    return result

def witnessed_transition_commitment(source_commitment: str, witness: RewriteWitness,
                                    target_commitment: str) -> str:
    """Bind endpoint commitments and canonical witness hash in a new domain."""
    payload = (_commitment_bytes(source_commitment) + rewrite_witness_hash(witness)
               + _commitment_bytes(target_commitment))
    return hashlib.sha256(TRANSITION_DOMAIN + payload).hexdigest()
