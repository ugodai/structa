"""Anchor checkpoints, fork comparison and signed checkpoints."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..dag.encoding import raw, u
from .anchor_store import AnchorRecord, _digest, verify_anchor_history
from .context import CheckpointContext, encode_context

# Independently retained checkpoints make rollback detection possible even when
# the local SQLite database is rewritten. The checkpoint must be stored outside
# the trust domain of the AnchorStore being checked.
CHECKPOINT_DOMAIN = b"STRUCTA-GRAPH-ANCHOR-CHECKPOINT-v1\0"
CONTEXT_CHECKPOINT_DOMAIN = b"STRUCTA-GRAPH-ANCHOR-CHECKPOINT-v2\0"

@dataclass(frozen=True, slots=True)
class AnchorCheckpoint:
    graph_id: str
    sequence: int
    record_hash: str
    graph_root: str
    snapshot_hash: str
    checkpoint_hash: str
    # binds the checkpoint to one policy, DAG, epoch and challenge
    context: CheckpointContext | None = None


def _checkpoint_digest(graph_id, sequence, record_hash, graph_root, snapshot_hash, context=None):
    gid = raw(graph_id)
    body = (u(len(gid), 32) + gid + u(sequence, 64) + _digest(record_hash) +
            _digest(graph_root) + _digest(snapshot_hash))
    if context is None:
        return hashlib.sha256(CHECKPOINT_DOMAIN + body).hexdigest()
    return hashlib.sha256(CONTEXT_CHECKPOINT_DOMAIN + body + encode_context(context)).hexdigest()


def create_anchor_checkpoint(record: AnchorRecord,
                             context: CheckpointContext | None = None) -> AnchorCheckpoint:
    digest = _checkpoint_digest(record.graph_id, record.sequence,
        record.record_hash, record.graph_root, record.snapshot_hash, context)
    return AnchorCheckpoint(record.graph_id, record.sequence, record.record_hash,
        record.graph_root, record.snapshot_hash, digest, context)


def verify_anchor_checkpoint(checkpoint: AnchorCheckpoint) -> bool:
    try:
        return checkpoint.sequence > 0 and checkpoint.checkpoint_hash == _checkpoint_digest(
            checkpoint.graph_id, checkpoint.sequence, checkpoint.record_hash,
            checkpoint.graph_root, checkpoint.snapshot_hash, checkpoint.context)
    except (TypeError, ValueError, OverflowError):
        return False


def encode_anchor_checkpoint(checkpoint: AnchorCheckpoint) -> bytes:
    if not verify_anchor_checkpoint(checkpoint):
        raise ValueError("invalid anchor checkpoint")
    gid = raw(checkpoint.graph_id)
    context = checkpoint.context
    return ((b"STRUCTAAC\x01" if context is None else b"STRUCTAAC\x02") +
        u(len(gid), 32) + gid + u(checkpoint.sequence, 64) +
        _digest(checkpoint.record_hash) + _digest(checkpoint.graph_root) +
        _digest(checkpoint.snapshot_hash) + _digest(checkpoint.checkpoint_hash) +
        (b"" if context is None else encode_context(context)))


def decode_anchor_checkpoint(data: bytes) -> AnchorCheckpoint:
    # Strict, length-delimited decoder; reject truncation and trailing bytes.
    if not isinstance(data, bytes) or not data.startswith((b"STRUCTAAC\x01", b"STRUCTAAC\x02")):
        raise ValueError("invalid checkpoint header")
    pos = len(b"STRUCTAAC\x01")
    def take(n):
        nonlocal pos
        if n < 0 or pos + n > len(data): raise ValueError("truncated checkpoint")
        value = data[pos:pos+n]; pos += n; return value
    gid_len = int.from_bytes(take(4), "big")
    try: graph_id = take(gid_len).decode("utf-8")
    except UnicodeDecodeError as e: raise ValueError("invalid graph id encoding") from e
    sequence = int.from_bytes(take(8), "big")
    hashes = [take(32).hex() for _ in range(4)]
    context = None
    if data.startswith(b"STRUCTAAC\x02"):
        context = CheckpointContext(take(32), take(32), int.from_bytes(take(8), "big"), take(32))
    if pos != len(data): raise ValueError("trailing checkpoint bytes")
    cp = AnchorCheckpoint(graph_id, sequence, *hashes, context)
    if not verify_anchor_checkpoint(cp): raise ValueError("checkpoint hash mismatch")
    return cp


class CheckpointStatus:
    INVALID_HISTORY = "invalid_history"
    INVALID_CHECKPOINT = "invalid_checkpoint"
    ROLLBACK = "rollback_or_truncation"
    CONFLICT = "fork_or_conflict"
    EXACT = "exact_checkpoint"
    EXTENDS = "valid_extension"

@dataclass(frozen=True, slots=True)
class CheckpointVerification:
    status: str
    valid: bool
    errors: tuple[str, ...]
    latest_sequence: int
    checkpoint_sequence: int


def verify_history_against_checkpoint(records: tuple[AnchorRecord, ...],
                                      checkpoint: AnchorCheckpoint) -> CheckpointVerification:
    def result(status, errors=()):
        return CheckpointVerification(status, status in (CheckpointStatus.EXACT, CheckpointStatus.EXTENDS),
            tuple(errors), records[-1].sequence if records else 0, checkpoint.sequence)
    if not verify_anchor_checkpoint(checkpoint):
        return result(CheckpointStatus.INVALID_CHECKPOINT, ("checkpoint hash mismatch",))
    audit = verify_anchor_history(records)
    if not audit.valid:
        return result(CheckpointStatus.INVALID_HISTORY, audit.errors)
    if not records or records[0].graph_id != checkpoint.graph_id:
        return result(CheckpointStatus.ROLLBACK, ("checkpoint graph history is missing",))
    if len(records) < checkpoint.sequence:
        return result(CheckpointStatus.ROLLBACK, ("history ends before checkpoint",))
    at_checkpoint = records[checkpoint.sequence - 1]
    if (at_checkpoint.record_hash, at_checkpoint.graph_root, at_checkpoint.snapshot_hash) != (
        checkpoint.record_hash, checkpoint.graph_root, checkpoint.snapshot_hash):
        return result(CheckpointStatus.CONFLICT, ("history conflicts with independently held checkpoint",))
    if len(records) == checkpoint.sequence:
        return result(CheckpointStatus.EXACT)
    return result(CheckpointStatus.EXTENDS)


@dataclass(frozen=True, slots=True)
class ForkComparison:
    graph_id: str | None
    common_prefix_length: int
    divergence_sequence: int | None
    left_length: int
    right_length: int
    same_history: bool
    longer_history_selected: bool = False


def compare_anchor_histories(left: tuple[AnchorRecord, ...],
                             right: tuple[AnchorRecord, ...]) -> ForkComparison:
    left_id = left[0].graph_id if left else None
    right_id = right[0].graph_id if right else None
    if left_id != right_id:
        raise ValueError("cannot compare histories for different graph ids")
    common = 0
    for a, b in zip(left, right):
        if a.record_hash != b.record_hash: break
        common += 1
    same = common == len(left) == len(right)
    return ForkComparison(left_id, common, None if same else common + 1,
                          len(left), len(right), same, False)

# Authenticated checkpoints use Ed25519. Public keys are identified by their
# SHA-256 fingerprint; trust is supplied out-of-band by the caller.
SIGNED_CHECKPOINT_DOMAIN = b"STRUCTA-SIGNED-ANCHOR-CHECKPOINT-v1\0"

@dataclass(frozen=True, slots=True)
class SignedAnchorCheckpoint:
    checkpoint: AnchorCheckpoint
    key_id: str
    public_key: bytes
    signature: bytes

@dataclass(frozen=True, slots=True)
class AnchorTrustStore:
    """Explicit trust policy: key IDs map to trusted raw Ed25519 public keys."""
    trusted_keys: tuple[tuple[str, bytes], ...]
    revoked_key_ids: tuple[str, ...] = ()

    @classmethod
    def from_public_keys(cls, public_keys, revoked_key_ids=()):
        entries=[]
        for key in public_keys:
            raw_key=bytes(key)
            if len(raw_key)!=32: raise ValueError("Ed25519 public key must be 32 bytes")
            kid=hashlib.sha256(raw_key).hexdigest()
            entries.append((kid,raw_key))
        if len({k for k,_ in entries}) != len(entries): raise ValueError("duplicate trusted key")
        return cls(tuple(sorted(entries)),tuple(sorted(set(revoked_key_ids))))

    def resolve(self, key_id):
        if key_id in self.revoked_key_ids: return None
        return dict(self.trusted_keys).get(key_id)


def _signed_checkpoint_message(checkpoint, key_id, public_key):
    kid=bytes.fromhex(key_id)
    encoded=encode_anchor_checkpoint(checkpoint)
    return SIGNED_CHECKPOINT_DOMAIN + u(len(encoded),32) + encoded + kid + public_key


def sign_anchor_checkpoint(checkpoint: AnchorCheckpoint, private_key) -> SignedAnchorCheckpoint:
    """Sign a checkpoint using a cryptography Ed25519PrivateKey."""
    if not verify_anchor_checkpoint(checkpoint): raise ValueError("invalid checkpoint")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not isinstance(private_key, Ed25519PrivateKey): raise TypeError("expected Ed25519PrivateKey")
    public=private_key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    key_id=hashlib.sha256(public).hexdigest()
    signature=private_key.sign(_signed_checkpoint_message(checkpoint,key_id,public))
    return SignedAnchorCheckpoint(checkpoint,key_id,public,signature)


def verify_signed_anchor_checkpoint(signed: SignedAnchorCheckpoint, trust_store: AnchorTrustStore) -> bool:
    """Verify checkpoint integrity, key identity, trust membership and signature."""
    try:
        if not verify_anchor_checkpoint(signed.checkpoint): return False
        if len(signed.public_key)!=32 or len(signed.signature)!=64: return False
        if hashlib.sha256(signed.public_key).hexdigest()!=signed.key_id: return False
        trusted=trust_store.resolve(signed.key_id)
        if trusted is None or trusted != signed.public_key: return False
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(trusted).verify(
                signed.signature,_signed_checkpoint_message(signed.checkpoint,signed.key_id,signed.public_key))
        except InvalidSignature:
            return False
        return True
    except (ValueError, TypeError, KeyError):
        return False


def encode_signed_anchor_checkpoint(signed: SignedAnchorCheckpoint) -> bytes:
    if len(signed.public_key)!=32 or len(signed.signature)!=64 or len(signed.key_id)!=64:
        raise ValueError("invalid signed checkpoint fields")
    if hashlib.sha256(signed.public_key).hexdigest()!=signed.key_id:
        raise ValueError("key id does not match public key")
    checkpoint_bytes=encode_anchor_checkpoint(signed.checkpoint)
    return (b"STRUCTASAC\x01" + u(len(checkpoint_bytes),32) + checkpoint_bytes +
        bytes.fromhex(signed.key_id) + signed.public_key + signed.signature)


def decode_signed_anchor_checkpoint(data: bytes) -> SignedAnchorCheckpoint:
    if not isinstance(data,bytes) or not data.startswith(b"STRUCTASAC\x01"):
        raise ValueError("invalid signed checkpoint header")
    pos=len(b"STRUCTASAC\x01")
    def take(n):
        nonlocal pos
        if n<0 or pos+n>len(data): raise ValueError("truncated signed checkpoint")
        b=data[pos:pos+n]; pos+=n; return b
    n=int.from_bytes(take(4),"big")
    checkpoint=decode_anchor_checkpoint(take(n))
    key_id=take(32).hex(); public=take(32); signature=take(64)
    if pos!=len(data): raise ValueError("trailing signed checkpoint bytes")
    result=SignedAnchorCheckpoint(checkpoint,key_id,public,signature)
    if encode_signed_anchor_checkpoint(result)!=data: raise ValueError("non-canonical signed checkpoint")
    return result

# Key lifecycle and threshold authorization are policy layers over the existing
