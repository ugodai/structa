"""Canonical partition-state encoding and commitments."""
from __future__ import annotations
from ..quotient.partition import validate_partition
import hashlib
from ..dag.encoding import enc, raw, u

STATE_MAGIC = b"STRUCTA-PARTITION-STATE\0"
STATE_VERSION = 1
STATE_DOMAIN = b"STRUCTA-PARTITION-STATE-HASH-v1\0"

def _blob(value: bytes) -> bytes:
    return u(len(value), 32) + value

def encode_partition_state(partition) -> bytes:
    """Canonicalize block and relatum order without changing partition semantics."""
    validate_partition(partition)
    blocks=[]
    for block in partition:
        members=sorted(enc(relatum) for relatum in block)
        blocks.append(u(len(members),32)+b"".join(_blob(x) for x in members))
    blocks.sort()
    return STATE_MAGIC + u(STATE_VERSION,16) + u(len(blocks),32) + b"".join(_blob(b) for b in blocks)

def partition_state_commitment(partition) -> str:
    return hashlib.sha256(STATE_DOMAIN + encode_partition_state(partition)).hexdigest()
