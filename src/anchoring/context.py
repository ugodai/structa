"""What a checkpoint is for: one policy, one DAG, one epoch, one challenge."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..dag.encoding import CanonicalEncodingError, u

DAG_ROOT_DOMAIN = b'STRUCTA-DAG-ROOT-v1\0'

@dataclass(frozen=True, slots=True)
class CheckpointContext:
    policy_hash: bytes
    dag_root: bytes
    epoch: int
    nonce: bytes

def encode_context(context: CheckpointContext) -> bytes:
    """Field order: policy_hash, dag_root, epoch (u64), nonce."""
    for value in (context.policy_hash, context.dag_root, context.nonce):
        if not isinstance(value, bytes) or len(value) != 32:
            raise CanonicalEncodingError('context digests and nonce must be 32 bytes')
    return context.policy_hash + context.dag_root + u(context.epoch, 64) + context.nonce

def dag_root(node_digests) -> bytes:
    """Commitment to a set of node digests."""
    digests = sorted(set(node_digests))
    return hashlib.sha256(DAG_ROOT_DOMAIN + u(len(digests), 32) + b''.join(digests)).digest()
