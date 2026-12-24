"""Append-only local reference store for externally anchoring graph roots.

The store provides tamper-evident sequencing, not authenticated authorship or
trusted time. A production backend can implement the same AnchorStore protocol.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
import hashlib
import sqlite3
from .encoding import raw, u
from .graph_integrity import IntegrityManifest, GraphSnapshot, verify_graph_snapshot

ANCHOR_DOMAIN=b"DLP-GRAPH-ANCHOR-RECORD-v1\0"
ZERO_HASH="00"*32

@dataclass(frozen=True, slots=True)
class AnchorRecord:
    graph_id: str
    sequence: int
    graph_root: str
    snapshot_hash: str
    previous_record_hash: str
    record_hash: str
    observed_at: str | None = None

def _digest(value: str) -> bytes:
    try: b=bytes.fromhex(value)
    except (TypeError,ValueError) as e: raise ValueError("digest must be hexadecimal") from e
    if len(b)!=32: raise ValueError("digest must be 32 bytes")
    return b

def anchor_record_hash(graph_id, sequence, graph_root, snapshot_hash, previous_record_hash, observed_at=None):
    gid=raw(graph_id); ts=raw(observed_at or "")
    payload=(u(len(gid),32)+gid+u(sequence,64)+_digest(graph_root)+_digest(snapshot_hash)
             +_digest(previous_record_hash)+u(len(ts),32)+ts)
    return hashlib.sha256(ANCHOR_DOMAIN+payload).hexdigest()

class AnchorStore(Protocol):
    def append(self, graph_id: str, manifest: IntegrityManifest, observed_at: str | None = None) -> AnchorRecord: ...
    def get(self, graph_id: str, sequence: int | None = None) -> AnchorRecord | None: ...
    def history(self, graph_id: str) -> tuple[AnchorRecord,...]: ...

class SQLiteAnchorStore:
    """SQLite reference backend; records are append-only through this API."""
    def __init__(self, path: str | Path):
        self.path=str(path)
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS anchors (
                graph_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                graph_root TEXT NOT NULL, snapshot_hash TEXT NOT NULL,
                previous_record_hash TEXT NOT NULL, record_hash TEXT NOT NULL,
                observed_at TEXT, PRIMARY KEY(graph_id, sequence), UNIQUE(graph_id, record_hash))""")
    def _connect(self): return sqlite3.connect(self.path, timeout=10)
    def history(self, graph_id):
        with self._connect() as db:
            rows=db.execute("SELECT graph_id,sequence,graph_root,snapshot_hash,previous_record_hash,record_hash,observed_at FROM anchors WHERE graph_id=? ORDER BY sequence",(graph_id,)).fetchall()
        return tuple(AnchorRecord(*r) for r in rows)
    def get(self, graph_id, sequence=None):
        with self._connect() as db:
            if sequence is None: row=db.execute("SELECT graph_id,sequence,graph_root,snapshot_hash,previous_record_hash,record_hash,observed_at FROM anchors WHERE graph_id=? ORDER BY sequence DESC LIMIT 1",(graph_id,)).fetchone()
            else: row=db.execute("SELECT graph_id,sequence,graph_root,snapshot_hash,previous_record_hash,record_hash,observed_at FROM anchors WHERE graph_id=? AND sequence=?",(graph_id,sequence)).fetchone()
        return AnchorRecord(*row) if row else None
    def append(self, graph_id, manifest, observed_at=None):
        if not graph_id: raise ValueError("graph_id must be non-empty")
        _digest(manifest.graph_root); _digest(manifest.snapshot_hash)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT sequence,record_hash,graph_root,snapshot_hash FROM anchors WHERE graph_id=? ORDER BY sequence DESC LIMIT 1",(graph_id,)).fetchone()
            seq=1 if row is None else row[0]+1
            previous=ZERO_HASH if row is None else row[1]
            if row and row[2:4]==(manifest.graph_root,manifest.snapshot_hash):
                raise ValueError("identical graph root is already the latest anchor")
            rh=anchor_record_hash(graph_id,seq,manifest.graph_root,manifest.snapshot_hash,previous,observed_at)
            db.execute("INSERT INTO anchors VALUES(?,?,?,?,?,?,?)",(graph_id,seq,manifest.graph_root,manifest.snapshot_hash,previous,rh,observed_at))
        return AnchorRecord(graph_id,seq,manifest.graph_root,manifest.snapshot_hash,previous,rh,observed_at)

@dataclass(frozen=True, slots=True)
class AnchorVerification:
    valid: bool
    errors: tuple[str,...]
    record: AnchorRecord | None

def verify_anchor_history(records: tuple[AnchorRecord,...]) -> AnchorVerification:
    errors=[]; previous=ZERO_HASH
    if not records: errors.append("anchor history is empty")
    graph_id=records[0].graph_id if records else None
    for i,r in enumerate(records,1):
        if r.graph_id != graph_id: errors.append(f"record {i}: graph id mismatch")
        if r.sequence != i: errors.append(f"record {i}: sequence gap or rollback")
        if r.previous_record_hash != previous: errors.append(f"record {i}: previous hash mismatch")
        expected=anchor_record_hash(r.graph_id,r.sequence,r.graph_root,r.snapshot_hash,r.previous_record_hash,r.observed_at)
        if r.record_hash != expected: errors.append(f"record {i}: record hash mismatch")
        previous=r.record_hash
    return AnchorVerification(not errors,tuple(errors),records[-1] if records else None)

def verify_snapshot_against_anchor(snapshot: GraphSnapshot, manifest: IntegrityManifest, record: AnchorRecord) -> AnchorVerification:
    errors=[]
    result=verify_graph_snapshot(snapshot,manifest)
    if not result.valid: errors.extend(f"manifest: {e}" for e in result.errors)
    if manifest.graph_root != record.graph_root: errors.append("anchored graph root mismatch")
    if manifest.snapshot_hash != record.snapshot_hash: errors.append("anchored snapshot hash mismatch")
    if record.record_hash != anchor_record_hash(record.graph_id,record.sequence,record.graph_root,record.snapshot_hash,record.previous_record_hash,record.observed_at): errors.append("anchor record hash mismatch")
    return AnchorVerification(not errors,tuple(errors),record)

# Independently retained checkpoints make rollback detection possible even when
# the local SQLite database is rewritten. The checkpoint must be stored outside
# the trust domain of the AnchorStore being checked.
CHECKPOINT_DOMAIN = b"DLP-GRAPH-ANCHOR-CHECKPOINT-v1\0"

@dataclass(frozen=True, slots=True)
class AnchorCheckpoint:
    graph_id: str
    sequence: int
    record_hash: str
    graph_root: str
    snapshot_hash: str
    checkpoint_hash: str


def _checkpoint_digest(graph_id, sequence, record_hash, graph_root, snapshot_hash):
    gid = raw(graph_id)
    return hashlib.sha256(CHECKPOINT_DOMAIN + u(len(gid), 32) + gid +
        u(sequence, 64) + _digest(record_hash) + _digest(graph_root) +
        _digest(snapshot_hash)).hexdigest()


def create_anchor_checkpoint(record: AnchorRecord) -> AnchorCheckpoint:
    digest = _checkpoint_digest(record.graph_id, record.sequence,
        record.record_hash, record.graph_root, record.snapshot_hash)
    return AnchorCheckpoint(record.graph_id, record.sequence, record.record_hash,
        record.graph_root, record.snapshot_hash, digest)


def verify_anchor_checkpoint(checkpoint: AnchorCheckpoint) -> bool:
    try:
        return checkpoint.sequence > 0 and checkpoint.checkpoint_hash == _checkpoint_digest(
            checkpoint.graph_id, checkpoint.sequence, checkpoint.record_hash,
            checkpoint.graph_root, checkpoint.snapshot_hash)
    except (TypeError, ValueError, OverflowError):
        return False


def encode_anchor_checkpoint(checkpoint: AnchorCheckpoint) -> bytes:
    if not verify_anchor_checkpoint(checkpoint):
        raise ValueError("invalid anchor checkpoint")
    gid = raw(checkpoint.graph_id)
    return (b"DLPAC\x01" + u(len(gid), 32) + gid + u(checkpoint.sequence, 64) +
        _digest(checkpoint.record_hash) + _digest(checkpoint.graph_root) +
        _digest(checkpoint.snapshot_hash) + _digest(checkpoint.checkpoint_hash))


def decode_anchor_checkpoint(data: bytes) -> AnchorCheckpoint:
    # Strict, length-delimited decoder; reject truncation and trailing bytes.
    if not isinstance(data, bytes) or not data.startswith(b"DLPAC\x01"):
        raise ValueError("invalid checkpoint header")
    pos = 6
    def take(n):
        nonlocal pos
        if n < 0 or pos + n > len(data): raise ValueError("truncated checkpoint")
        value = data[pos:pos+n]; pos += n; return value
    gid_len = int.from_bytes(take(4), "big")
    try: graph_id = take(gid_len).decode("utf-8")
    except UnicodeDecodeError as e: raise ValueError("invalid graph id encoding") from e
    sequence = int.from_bytes(take(8), "big")
    hashes = [take(32).hex() for _ in range(4)]
    if pos != len(data): raise ValueError("trailing checkpoint bytes")
    cp = AnchorCheckpoint(graph_id, sequence, *hashes)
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
SIGNED_CHECKPOINT_DOMAIN = b"DLP-SIGNED-ANCHOR-CHECKPOINT-v1\0"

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
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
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
    return (b"DLPSAC\x01" + u(len(checkpoint_bytes),32) + checkpoint_bytes +
        bytes.fromhex(signed.key_id) + signed.public_key + signed.signature)


def decode_signed_anchor_checkpoint(data: bytes) -> SignedAnchorCheckpoint:
    if not isinstance(data,bytes) or not data.startswith(b"DLPSAC\x01"):
        raise ValueError("invalid signed checkpoint header")
    pos=7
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
# Ed25519 checkpoint primitive. Registry state is caller-managed and must itself
# be distributed/retained according to an explicit trust policy.
KEY_EVENT_DOMAIN = b"DLP-ANCHOR-KEY-EVENT-v1\0"

@dataclass(frozen=True, slots=True)
class KeyRecord:
    key_id: str
    public_key: bytes
    registered_at_sequence: int
    revoked_at_sequence: int | None = None
    replaced_by: str | None = None

@dataclass(frozen=True, slots=True)
class KeyLifecycleEvent:
    sequence: int
    action: str
    key_id: str
    related_key_id: str | None
    previous_event_hash: str
    event_hash: str

@dataclass(frozen=True, slots=True)
class KeyRegistry:
    records: tuple[KeyRecord, ...] = ()
    events: tuple[KeyLifecycleEvent, ...] = ()

    def resolve(self, key_id: str, at_sequence: int) -> bytes | None:
        for record in self.records:
            if record.key_id == key_id:
                if at_sequence < record.registered_at_sequence: return None
                if record.revoked_at_sequence is not None and at_sequence >= record.revoked_at_sequence: return None
                return record.public_key
        return None


def _key_event_hash(sequence, action, key_id, related_key_id, previous):
    fields=(action.encode("ascii"), bytes.fromhex(key_id),
            bytes.fromhex(related_key_id) if related_key_id else b"")
    payload=u(sequence,64)+b"".join(u(len(x),32)+x for x in fields)+_digest(previous)
    return hashlib.sha256(KEY_EVENT_DOMAIN+payload).hexdigest()


def register_anchor_key(registry: KeyRegistry, public_key: bytes, at_sequence: int) -> KeyRegistry:
    public_key=bytes(public_key)
    if len(public_key)!=32 or at_sequence<1: raise ValueError("invalid key registration")
    key_id=hashlib.sha256(public_key).hexdigest()
    if any(r.key_id==key_id for r in registry.records): raise ValueError("key already registered")
    return _append_key_event(registry, KeyRecord(key_id,public_key,at_sequence),"register",key_id,None)


def revoke_anchor_key(registry: KeyRegistry, key_id: str, at_sequence: int) -> KeyRegistry:
    found=next((r for r in registry.records if r.key_id==key_id),None)
    if found is None: raise ValueError("unknown key")
    if found.revoked_at_sequence is not None: raise ValueError("key already revoked")
    if at_sequence < found.registered_at_sequence: raise ValueError("revocation precedes registration")
    records=tuple(KeyRecord(r.key_id,r.public_key,r.registered_at_sequence,
        at_sequence if r.key_id==key_id else r.revoked_at_sequence,r.replaced_by) for r in registry.records)
    return _append_key_event(KeyRegistry(records,registry.events),None,"revoke",key_id,None)


def rotate_anchor_key(registry: KeyRegistry, old_key_id: str, new_public_key: bytes, at_sequence: int) -> KeyRegistry:
    current=next((r for r in registry.records if r.key_id==old_key_id),None)
    if current is None or current.revoked_at_sequence is not None: raise ValueError("old key is not active")
    new_public_key=bytes(new_public_key)
    if len(new_public_key)!=32 or at_sequence < current.registered_at_sequence: raise ValueError("invalid rotation")
    new_id=hashlib.sha256(new_public_key).hexdigest()
    if any(r.key_id==new_id for r in registry.records): raise ValueError("new key already registered")
    records=tuple(KeyRecord(r.key_id,r.public_key,r.registered_at_sequence,
        at_sequence if r.key_id==old_key_id else r.revoked_at_sequence,
        new_id if r.key_id==old_key_id else r.replaced_by) for r in registry.records)
    return _append_key_event(KeyRegistry(records,registry.events),KeyRecord(new_id,new_public_key,at_sequence),"rotate",old_key_id,new_id)


def _append_key_event(registry, new_record, action, key_id, related):
    previous=registry.events[-1].event_hash if registry.events else ZERO_HASH
    seq=len(registry.events)+1
    digest=_key_event_hash(seq,action,key_id,related,previous)
    event=KeyLifecycleEvent(seq,action,key_id,related,previous,digest)
    records=registry.records+((new_record,) if new_record else ())
    return KeyRegistry(records,registry.events+(event,))


def verify_key_registry(registry: KeyRegistry) -> bool:
    previous=ZERO_HASH
    for i,event in enumerate(registry.events,1):
        if event.sequence!=i or event.previous_event_hash!=previous: return False
        try: expected=_key_event_hash(i,event.action,event.key_id,event.related_key_id,previous)
        except (ValueError,TypeError): return False
        if event.event_hash!=expected: return False
        previous=event.event_hash
    for record in registry.records:
        if len(record.public_key)!=32 or hashlib.sha256(record.public_key).hexdigest()!=record.key_id: return False
        if record.registered_at_sequence<1: return False
        if record.revoked_at_sequence is not None and record.revoked_at_sequence<record.registered_at_sequence: return False
    return True


@dataclass(frozen=True, slots=True)
class ThresholdPolicy:
    threshold: int
    authorized_key_ids: tuple[str, ...]

    def __post_init__(self):
        if self.threshold<1 or self.threshold>len(self.authorized_key_ids): raise ValueError("invalid threshold")
        if len(set(self.authorized_key_ids))!=len(self.authorized_key_ids): raise ValueError("duplicate authorized key")
        for key_id in self.authorized_key_ids: _digest(key_id)

@dataclass(frozen=True, slots=True)
class ThresholdSignedCheckpoint:
    checkpoint: AnchorCheckpoint
    signatures: tuple[SignedAnchorCheckpoint, ...]

@dataclass(frozen=True, slots=True)
class ThresholdVerification:
    valid: bool
    valid_signers: tuple[str, ...]
    required: int
    errors: tuple[str, ...]


def sign_threshold_checkpoint(checkpoint: AnchorCheckpoint, private_keys) -> ThresholdSignedCheckpoint:
    signatures=tuple(sign_anchor_checkpoint(checkpoint,key) for key in private_keys)
    if len({s.key_id for s in signatures})!=len(signatures): raise ValueError("duplicate threshold signer")
    return ThresholdSignedCheckpoint(checkpoint,signatures)


def verify_threshold_checkpoint(signed: ThresholdSignedCheckpoint, policy: ThresholdPolicy,
                                registry: KeyRegistry, at_sequence: int) -> ThresholdVerification:
    valid=[]; errors=[]
    if not verify_anchor_checkpoint(signed.checkpoint): errors.append("invalid checkpoint")
    if not verify_key_registry(registry): errors.append("invalid key registry")
    seen=set()
    for item in signed.signatures:
        kid=item.key_id
        if kid in seen: errors.append("duplicate signer"); continue
        seen.add(kid)
        if kid not in policy.authorized_key_ids: errors.append(f"unauthorized signer: {kid}"); continue
        trusted=registry.resolve(kid,at_sequence)
        if trusted is None or trusted!=item.public_key: errors.append(f"inactive or unknown signer: {kid}"); continue
        trust=AnchorTrustStore.from_public_keys([trusted])
        if not verify_signed_anchor_checkpoint(item,trust): errors.append(f"invalid signature: {kid}"); continue
        valid.append(kid)
    if len(valid)<policy.threshold: errors.append("threshold not met")
    return ThresholdVerification(not errors,tuple(sorted(valid)),policy.threshold,tuple(errors))

# DLP-02.36: canonical, immutable governance-policy commitments. Policy-bound
# signatures authenticate both the checkpoint and the exact policy commitment.
GOVERNANCE_POLICY_DOMAIN = b"DLP-GOVERNANCE-POLICY-v1\0"
GOVERNED_SIGNATURE_DOMAIN = b"DLP-GOVERNED-ANCHOR-CHECKPOINT-v1\0"

@dataclass(frozen=True, slots=True)
class GovernancePolicy:
    version: int
    effective_from_sequence: int
    threshold: int
    authorized_key_ids: tuple[str, ...]

    def __post_init__(self):
        if self.version != 1: raise ValueError("unsupported governance policy version")
        if self.effective_from_sequence < 1: raise ValueError("invalid policy effective sequence")
        if self.threshold < 1 or self.threshold > len(self.authorized_key_ids): raise ValueError("invalid policy threshold")
        if tuple(sorted(self.authorized_key_ids)) != self.authorized_key_ids: raise ValueError("authorized key IDs must be sorted")
        if len(set(self.authorized_key_ids)) != len(self.authorized_key_ids): raise ValueError("duplicate authorized key")
        for key_id in self.authorized_key_ids: _digest(key_id)


def encode_governance_policy(policy: GovernancePolicy) -> bytes:
    if not isinstance(policy, GovernancePolicy): raise TypeError("expected GovernancePolicy")
    out = bytearray(GOVERNANCE_POLICY_DOMAIN)
    out.extend(u(policy.version, 16))
    out.extend(u(policy.effective_from_sequence, 64))
    out.extend(u(policy.threshold, 32))
    out.extend(u(len(policy.authorized_key_ids), 32))
    for key_id in policy.authorized_key_ids: out.extend(bytes.fromhex(key_id))
    return bytes(out)


def decode_governance_policy(data: bytes) -> GovernancePolicy:
    if not isinstance(data, bytes) or not data.startswith(GOVERNANCE_POLICY_DOMAIN):
        raise ValueError("invalid governance policy header")
    pos = len(GOVERNANCE_POLICY_DOMAIN)
    def take(n):
        nonlocal pos
        if n < 0 or pos + n > len(data): raise ValueError("truncated governance policy")
        result = data[pos:pos+n]; pos += n; return result
    version = int.from_bytes(take(2), "big")
    effective = int.from_bytes(take(8), "big")
    threshold = int.from_bytes(take(4), "big")
    count = int.from_bytes(take(4), "big")
    if count > (len(data)-pos)//32: raise ValueError("truncated policy key list")
    keys = tuple(take(32).hex() for _ in range(count))
    if pos != len(data): raise ValueError("trailing governance policy bytes")
    policy = GovernancePolicy(version, effective, threshold, keys)
    if encode_governance_policy(policy) != data: raise ValueError("non-canonical governance policy")
    return policy


def governance_policy_commitment(policy: GovernancePolicy) -> str:
    return hashlib.sha256(encode_governance_policy(policy)).hexdigest()


@dataclass(frozen=True, slots=True)
class PolicyBoundSignature:
    key_id: str
    public_key: bytes
    signature: bytes


@dataclass(frozen=True, slots=True)
class GovernedThresholdCheckpoint:
    checkpoint: AnchorCheckpoint
    policy_commitment: str
    signatures: tuple[PolicyBoundSignature, ...]


def _governed_message(checkpoint, policy_commitment):
    return (GOVERNED_SIGNATURE_DOMAIN + u(len(encode_anchor_checkpoint(checkpoint)), 32) +
            encode_anchor_checkpoint(checkpoint) + _digest(policy_commitment))


def sign_governed_checkpoint(checkpoint: AnchorCheckpoint, policy: GovernancePolicy,
                              private_keys) -> GovernedThresholdCheckpoint:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not verify_anchor_checkpoint(checkpoint): raise ValueError("invalid checkpoint")
    if checkpoint.sequence < policy.effective_from_sequence:
        raise ValueError("policy is not yet effective")
    commitment = governance_policy_commitment(policy)
    message = _governed_message(checkpoint, commitment)
    signatures = []
    for key in private_keys:
        if not isinstance(key, Ed25519PrivateKey): raise TypeError("expected Ed25519PrivateKey")
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        signatures.append(PolicyBoundSignature(hashlib.sha256(public).hexdigest(), public, key.sign(message)))
    if len({s.key_id for s in signatures}) != len(signatures): raise ValueError("duplicate signer")
    return GovernedThresholdCheckpoint(checkpoint, commitment, tuple(signatures))


@dataclass(frozen=True, slots=True)
class GovernanceVerification:
    valid: bool
    policy_commitment: str
    valid_signers: tuple[str, ...]
    required: int
    errors: tuple[str, ...]


def verify_governed_checkpoint(signed: GovernedThresholdCheckpoint, policy: GovernancePolicy,
                               registry: KeyRegistry) -> GovernanceVerification:
    errors = []
    try: expected_commitment = governance_policy_commitment(policy)
    except (TypeError, ValueError, OverflowError):
        return GovernanceVerification(False, "", (), 0, ("invalid governance policy",))
    if signed.policy_commitment != expected_commitment:
        errors.append("policy commitment mismatch")
    if not verify_anchor_checkpoint(signed.checkpoint):
        return GovernanceVerification(False, expected_commitment, (), policy.threshold, ("invalid checkpoint",))
    if signed.checkpoint.sequence < policy.effective_from_sequence:
        errors.append("policy not effective at checkpoint sequence")
    if not verify_key_registry(registry): errors.append("invalid key registry")
    valid = []; seen = set()
    message = _governed_message(signed.checkpoint, expected_commitment)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    for item in signed.signatures:
        kid = item.key_id
        if kid in seen:
            errors.append("duplicate signer"); continue
        seen.add(kid)
        if kid not in policy.authorized_key_ids:
            errors.append("unauthorized signer"); continue
        trusted = registry.resolve(kid, signed.checkpoint.sequence)
        if trusted is None or trusted != item.public_key:
            errors.append("inactive or unknown signer"); continue
        if hashlib.sha256(item.public_key).hexdigest() != kid or len(item.signature) != 64:
            errors.append("invalid signature fields"); continue
        try: Ed25519PublicKey.from_public_bytes(trusted).verify(item.signature, message)
        except (ValueError, InvalidSignature):
            errors.append("invalid policy-bound signature"); continue
        valid.append(kid)
    if len(valid) < policy.threshold: errors.append("threshold not met")
    return GovernanceVerification(not errors, expected_commitment, tuple(sorted(valid)), policy.threshold, tuple(errors))

# DLP-02.37: append-only governance policy evolution with authenticated transitions.
POLICY_TRANSITION_DOMAIN = b"DLP-GOVERNANCE-POLICY-TRANSITION-v1\0"

@dataclass(frozen=True, slots=True)
class PolicyTransition:
    sequence: int
    previous_commitment: str
    new_commitment: str
    previous_transition_hash: str
    transition_hash: str
    signatures: tuple[PolicyBoundSignature, ...]

@dataclass(frozen=True, slots=True)
class GovernanceHistory:
    policies: tuple[GovernancePolicy, ...]
    transitions: tuple[PolicyTransition, ...]

@dataclass(frozen=True, slots=True)
class GovernanceHistoryVerification:
    valid: bool
    errors: tuple[str, ...]
    latest_sequence: int
    latest_commitment: str | None


def _policy_transition_message(sequence, previous_commitment, new_commitment):
    return (POLICY_TRANSITION_DOMAIN + u(sequence, 64) +
            _digest(previous_commitment) + _digest(new_commitment))


def _policy_transition_hash(sequence, previous_commitment, new_commitment, previous_hash):
    return hashlib.sha256(POLICY_TRANSITION_DOMAIN + b"CHAIN\0" + u(sequence, 64) +
        _digest(previous_commitment) + _digest(new_commitment) + _digest(previous_hash)).hexdigest()


def authorize_policy_transition(old_policy: GovernancePolicy, new_policy: GovernancePolicy,
                                private_keys) -> tuple[PolicyBoundSignature, ...]:
    old_commitment = governance_policy_commitment(old_policy)
    new_commitment = governance_policy_commitment(new_policy)
    if new_policy.effective_from_sequence <= old_policy.effective_from_sequence:
        raise ValueError("new policy must have a later effective sequence")
    message = _policy_transition_message(new_policy.effective_from_sequence, old_commitment, new_commitment)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signatures = []
    for key in private_keys:
        if not isinstance(key, Ed25519PrivateKey): raise TypeError("expected Ed25519PrivateKey")
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        signatures.append(PolicyBoundSignature(hashlib.sha256(public).hexdigest(), public, key.sign(message)))
    if len({s.key_id for s in signatures}) != len(signatures): raise ValueError("duplicate transition signer")
    return tuple(signatures)


def append_policy_transition(history: GovernanceHistory, new_policy: GovernancePolicy,
                             signatures: tuple[PolicyBoundSignature, ...], registry: KeyRegistry) -> GovernanceHistory:
    audit = verify_governance_history(history, registry)
    if not audit.valid: raise ValueError("cannot extend invalid governance history")
    old_policy = history.policies[-1]
    if new_policy.effective_from_sequence <= old_policy.effective_from_sequence:
        raise ValueError("new policy must have a later effective sequence")
    # Transition is authorized by the policy being replaced, evaluated immediately before activation.
    transition_seq = new_policy.effective_from_sequence
    message = _policy_transition_message(transition_seq, governance_policy_commitment(old_policy),
                                        governance_policy_commitment(new_policy))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    valid = set()
    for item in signatures:
        if item.key_id in valid: raise ValueError("duplicate transition signer")
        if item.key_id not in old_policy.authorized_key_ids: continue
        trusted = registry.resolve(item.key_id, transition_seq - 1)
        if trusted is None or trusted != item.public_key: continue
        if hashlib.sha256(item.public_key).hexdigest() != item.key_id or len(item.signature) != 64: continue
        try: Ed25519PublicKey.from_public_bytes(trusted).verify(item.signature, message)
        except (ValueError, InvalidSignature): continue
        valid.add(item.key_id)
    if len(valid) < old_policy.threshold: raise ValueError("old policy transition threshold not met")
    previous = history.transitions[-1].transition_hash if history.transitions else ZERO_HASH
    old_c = governance_policy_commitment(old_policy); new_c = governance_policy_commitment(new_policy)
    digest = _policy_transition_hash(transition_seq, old_c, new_c, previous)
    transition = PolicyTransition(transition_seq, old_c, new_c, previous, digest, tuple(signatures))
    return GovernanceHistory(history.policies + (new_policy,), history.transitions + (transition,))


def verify_governance_history(history: GovernanceHistory, registry: KeyRegistry) -> GovernanceHistoryVerification:
    errors = []
    if not history.policies:
        return GovernanceHistoryVerification(False, ("empty governance history",), 0, None)
    if not verify_key_registry(registry): errors.append("invalid key registry")
    if len(history.transitions) != len(history.policies) - 1:
        errors.append("policy/transition count mismatch")
    for index, (old, new, transition) in enumerate(zip(history.policies, history.policies[1:], history.transitions), 1):
        try:
            old_c = governance_policy_commitment(old); new_c = governance_policy_commitment(new)
            expected_prev = history.transitions[index-2].transition_hash if index > 1 else ZERO_HASH
            if transition.sequence != new.effective_from_sequence: errors.append("transition sequence mismatch")
            if new.effective_from_sequence <= old.effective_from_sequence: errors.append("non-increasing policy sequence")
            if transition.previous_commitment != old_c or transition.new_commitment != new_c: errors.append("policy commitment chain mismatch")
            if transition.previous_transition_hash != expected_prev: errors.append("transition hash chain mismatch")
            expected_hash = _policy_transition_hash(transition.sequence, old_c, new_c, expected_prev)
            if transition.transition_hash != expected_hash: errors.append("transition hash mismatch")
            message = _policy_transition_message(transition.sequence, old_c, new_c)
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.exceptions import InvalidSignature
            valid = set()
            for item in transition.signatures:
                if item.key_id in valid: continue
                if item.key_id not in old.authorized_key_ids: continue
                trusted = registry.resolve(item.key_id, transition.sequence - 1)
                if trusted is None or trusted != item.public_key: continue
                if hashlib.sha256(item.public_key).hexdigest() != item.key_id or len(item.signature) != 64: continue
                try: Ed25519PublicKey.from_public_bytes(trusted).verify(item.signature, message)
                except (ValueError, InvalidSignature): continue
                valid.add(item.key_id)
            if len(valid) < old.threshold: errors.append("policy transition threshold not met")
        except (ValueError, TypeError, OverflowError): errors.append("invalid policy transition data")
    latest = history.policies[-1]
    return GovernanceHistoryVerification(not errors, tuple(errors), latest.effective_from_sequence,
                                         governance_policy_commitment(latest))


def policy_for_sequence(history: GovernanceHistory, sequence: int, registry: KeyRegistry) -> GovernancePolicy | None:
    if sequence < 1 or not verify_governance_history(history, registry).valid: return None
    applicable = [p for p in history.policies if p.effective_from_sequence <= sequence]
    return applicable[-1] if applicable else None


@dataclass(frozen=True, slots=True)
class HistoricalCheckpointVerification:
    valid: bool
    policy_commitment: str | None
    errors: tuple[str, ...]


def verify_historical_checkpoint(signed: GovernedThresholdCheckpoint, history: GovernanceHistory,
                                 registry: KeyRegistry) -> HistoricalCheckpointVerification:
    policy = policy_for_sequence(history, signed.checkpoint.sequence, registry)
    if policy is None:
        return HistoricalCheckpointVerification(False, None, ("no valid policy for checkpoint sequence",))
    result = verify_governed_checkpoint(signed, policy, registry)
    return HistoricalCheckpointVerification(result.valid, result.policy_commitment, result.errors)


def compare_governance_histories(left: GovernanceHistory, right: GovernanceHistory) -> ForkComparison:
    left_ids = tuple(governance_policy_commitment(p) for p in left.policies)
    right_ids = tuple(governance_policy_commitment(p) for p in right.policies)
    common = 0
    for a, b in zip(left_ids, right_ids):
        if a != b: break
        common += 1
    same = common == len(left_ids) == len(right_ids)
    return ForkComparison("governance-policy-history", common, None if same else common + 1,
                          len(left_ids), len(right_ids), same, False)

# DLP-02.38: genesis trust and independently retained governance-history anchors.
GOVERNANCE_GENESIS_DOMAIN = b"DLP-GOVERNANCE-GENESIS-TRUST-v1\0"
GOVERNANCE_HISTORY_ANCHOR_DOMAIN = b"DLP-GOVERNANCE-HISTORY-ANCHOR-v1\0"

@dataclass(frozen=True, slots=True)
class GovernanceGenesisTrust:
    genesis_commitment: str
    trust_key_ids: tuple[str, ...]
    threshold: int

    def __post_init__(self):
        _digest(self.genesis_commitment)
        if tuple(sorted(self.trust_key_ids)) != self.trust_key_ids or len(set(self.trust_key_ids)) != len(self.trust_key_ids):
            raise ValueError("genesis trust key IDs must be sorted and unique")
        for kid in self.trust_key_ids: _digest(kid)
        if self.threshold < 1 or self.threshold > len(self.trust_key_ids): raise ValueError("invalid genesis trust threshold")


def create_governance_genesis_trust(genesis_policy: GovernancePolicy, trust_public_keys: tuple[bytes, ...], threshold: int) -> GovernanceGenesisTrust:
    ids = tuple(sorted(hashlib.sha256(bytes(k)).hexdigest() for k in trust_public_keys))
    if any(len(bytes(k)) != 32 for k in trust_public_keys): raise ValueError("trust public keys must be 32 bytes")
    return GovernanceGenesisTrust(governance_policy_commitment(genesis_policy), ids, threshold)


def verify_governance_genesis(history: GovernanceHistory, trust: GovernanceGenesisTrust) -> bool:
    return bool(history.policies) and governance_policy_commitment(history.policies[0]) == trust.genesis_commitment


def governance_history_commitment(history: GovernanceHistory, registry: KeyRegistry) -> str:
    audit = verify_governance_history(history, registry)
    if not audit.valid: raise ValueError("invalid governance history")
    payload = bytearray(GOVERNANCE_HISTORY_ANCHOR_DOMAIN + b"HISTORY\0")
    payload.extend(u(len(history.policies), 32))
    for policy in history.policies: payload.extend(_digest(governance_policy_commitment(policy)))
    payload.extend(u(len(history.transitions), 32))
    for transition in history.transitions: payload.extend(_digest(transition.transition_hash))
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True)
class GovernanceHistoryAnchor:
    history_commitment: str
    genesis_commitment: str
    policy_count: int
    latest_sequence: int
    latest_policy_commitment: str
    previous_anchor_hash: str
    anchor_hash: str
    signatures: tuple[PolicyBoundSignature, ...]


def _governance_anchor_message(history_commitment, genesis_commitment, policy_count, latest_sequence,
                               latest_policy_commitment, previous_anchor_hash):
    return (GOVERNANCE_HISTORY_ANCHOR_DOMAIN + _digest(history_commitment) + _digest(genesis_commitment) +
            u(policy_count, 32) + u(latest_sequence, 64) + _digest(latest_policy_commitment) +
            _digest(previous_anchor_hash))


def _governance_anchor_hash(history_commitment, genesis_commitment, policy_count, latest_sequence,
                            latest_policy_commitment, previous_anchor_hash):
    return hashlib.sha256(GOVERNANCE_HISTORY_ANCHOR_DOMAIN + b"CHAIN\0" +
        _governance_anchor_message(history_commitment, genesis_commitment, policy_count, latest_sequence,
                                   latest_policy_commitment, previous_anchor_hash)).hexdigest()


def create_governance_history_anchor(history: GovernanceHistory, registry: KeyRegistry,
                                     genesis_trust: GovernanceGenesisTrust, private_keys,
                                     previous_anchor: GovernanceHistoryAnchor | None = None,
                                     trusted_public_keys: tuple[bytes, ...] | None = None) -> GovernanceHistoryAnchor:
    if not verify_governance_genesis(history, genesis_trust): raise ValueError("genesis policy does not match trust pin")
    history_c = governance_history_commitment(history, registry)
    latest = history.policies[-1]
    previous = previous_anchor.anchor_hash if previous_anchor else ZERO_HASH
    if previous_anchor:
        from cryptography.hazmat.primitives import serialization
        signer_public_keys = trusted_public_keys or tuple(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                                   for key in private_keys)
        if not _verify_governance_anchor_fields(previous_anchor, genesis_trust, signer_public_keys):
            raise ValueError("previous governance anchor is not trusted")
        if (previous_anchor.genesis_commitment != genesis_trust.genesis_commitment or
                latest.effective_from_sequence <= previous_anchor.latest_sequence):
            raise ValueError("anchor does not extend prior trusted state")
    count = len(history.policies); seq = latest.effective_from_sequence
    latest_c = governance_policy_commitment(latest)
    msg = _governance_anchor_message(history_c, genesis_trust.genesis_commitment, count, seq, latest_c, previous)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signatures=[]
    for key in private_keys:
        if not isinstance(key, Ed25519PrivateKey): raise TypeError("expected Ed25519PrivateKey")
        pub=key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        signatures.append(PolicyBoundSignature(hashlib.sha256(pub).hexdigest(),pub,key.sign(msg)))
    if len({s.key_id for s in signatures}) != len(signatures): raise ValueError("duplicate anchor signer")
    if not set(s.key_id for s in signatures).issubset(genesis_trust.trust_key_ids): raise ValueError("unauthorized independent anchor signer")
    if len(signatures) < genesis_trust.threshold: raise ValueError("independent anchor threshold not met")
    digest=_governance_anchor_hash(history_c,genesis_trust.genesis_commitment,count,seq,latest_c,previous)
    return GovernanceHistoryAnchor(history_c,genesis_trust.genesis_commitment,count,seq,latest_c,previous,digest,tuple(signatures))


def _verify_governance_anchor_fields(anchor, genesis_trust, trusted_public_keys, previous_anchor=None):
    try:
        trusted={hashlib.sha256(bytes(k)).hexdigest():bytes(k) for k in trusted_public_keys}
        if tuple(sorted(trusted)) != genesis_trust.trust_key_ids: return False
        if anchor.genesis_commitment != genesis_trust.genesis_commitment: return False
        expected_prev=previous_anchor.anchor_hash if previous_anchor else ZERO_HASH
        if anchor.previous_anchor_hash != expected_prev: return False
        if previous_anchor:
            if not _verify_governance_anchor_fields(previous_anchor,genesis_trust,trusted_public_keys): return False
            if anchor.latest_sequence <= previous_anchor.latest_sequence: return False
        if anchor.policy_count < 1 or anchor.latest_sequence < 1: return False
        if anchor.anchor_hash != _governance_anchor_hash(anchor.history_commitment,anchor.genesis_commitment,
                anchor.policy_count,anchor.latest_sequence,anchor.latest_policy_commitment,anchor.previous_anchor_hash): return False
        msg=_governance_anchor_message(anchor.history_commitment,anchor.genesis_commitment,anchor.policy_count,
            anchor.latest_sequence,anchor.latest_policy_commitment,anchor.previous_anchor_hash)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        valid=set()
        for item in anchor.signatures:
            if item.key_id in valid or item.key_id not in trusted or item.public_key != trusted[item.key_id]: continue
            if hashlib.sha256(item.public_key).hexdigest()!=item.key_id or len(item.signature)!=64: continue
            try: Ed25519PublicKey.from_public_bytes(item.public_key).verify(item.signature,msg)
            except (ValueError,InvalidSignature): continue
            valid.add(item.key_id)
        return len(valid)>=genesis_trust.threshold
    except (ValueError,TypeError,OverflowError): return False


def verify_governance_history_against_anchor(history: GovernanceHistory, registry: KeyRegistry,
        anchor: GovernanceHistoryAnchor, genesis_trust: GovernanceGenesisTrust,
        trusted_public_keys: tuple[bytes,...], previous_anchor: GovernanceHistoryAnchor | None = None) -> bool:
    try:
        if not verify_governance_genesis(history,genesis_trust): return False
        if governance_history_commitment(history,registry)!=anchor.history_commitment: return False
        latest=history.policies[-1]
        if len(history.policies)!=anchor.policy_count or latest.effective_from_sequence!=anchor.latest_sequence:
            return False
        if governance_policy_commitment(latest)!=anchor.latest_policy_commitment: return False
        return _verify_governance_anchor_fields(anchor,genesis_trust,trusted_public_keys,previous_anchor)
    except (ValueError,TypeError): return False


def detect_governance_history_rollback(history: GovernanceHistory, registry: KeyRegistry,
        retained_anchor: GovernanceHistoryAnchor) -> bool:
    try:
        return (len(history.policies)<retained_anchor.policy_count or
            history.policies[-1].effective_from_sequence<retained_anchor.latest_sequence or
            governance_history_commitment(history,registry)!=retained_anchor.history_commitment)
    except (ValueError,TypeError,IndexError): return True

# DLP-02.39: independent witness receipts and cross-witness consistency checks.
WITNESS_RECEIPT_DOMAIN = b"DLP-INDEPENDENT-WITNESS-RECEIPT-v1\0"

@dataclass(frozen=True, slots=True)
class WitnessReceipt:
    witness_id: str
    history_commitment: str
    genesis_commitment: str
    policy_count: int
    latest_sequence: int
    latest_policy_commitment: str
    previous_anchor_hash: str
    observed_anchor_hash: str
    signature: bytes

@dataclass(frozen=True, slots=True)
class WitnessPublication:
    receipts: tuple[WitnessReceipt, ...]

@dataclass(frozen=True, slots=True)
class WitnessVerification:
    valid: bool
    accepted_witnesses: tuple[str, ...]
    rejected_witnesses: tuple[str, ...]
    equivocations: tuple[str, ...]
    errors: tuple[str, ...]


def _witness_receipt_message(witness_id, anchor):
    return (WITNESS_RECEIPT_DOMAIN + u(len(witness_id.encode("utf-8")),32) + witness_id.encode("utf-8") + _digest(anchor.history_commitment) +
            _digest(anchor.genesis_commitment) + u(anchor.policy_count, 32) +
            u(anchor.latest_sequence, 64) + _digest(anchor.latest_policy_commitment) +
            _digest(anchor.previous_anchor_hash) + _digest(anchor.anchor_hash))


def create_witness_receipt(anchor: GovernanceHistoryAnchor, witness_id: str, private_key) -> WitnessReceipt:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not isinstance(private_key, Ed25519PrivateKey): raise TypeError("expected Ed25519PrivateKey")
    if not isinstance(witness_id, str) or not witness_id: raise ValueError("invalid witness ID")
    message = _witness_receipt_message(witness_id, anchor)
    return WitnessReceipt(witness_id, anchor.history_commitment, anchor.genesis_commitment,
        anchor.policy_count, anchor.latest_sequence, anchor.latest_policy_commitment,
        anchor.previous_anchor_hash, anchor.anchor_hash, private_key.sign(message))


def verify_witness_publication(publication: WitnessPublication, trusted_witness_keys: dict[str, bytes],
                               minimum_witnesses: int = 1) -> WitnessVerification:
    errors=[]; accepted=set(); rejected=set(); seen={}; equivocations=set()
    if minimum_witnesses < 1: return WitnessVerification(False,(),(),(),("invalid witness threshold",))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    for receipt in publication.receipts:
        wid=receipt.witness_id
        if wid in seen:
            if seen[wid] != (receipt.latest_sequence, receipt.history_commitment, receipt.observed_anchor_hash):
                equivocations.add(wid)
            rejected.add(wid); continue
        seen[wid]=(receipt.latest_sequence, receipt.history_commitment, receipt.observed_anchor_hash)
        public=trusted_witness_keys.get(wid)
        if public is None or len(public)!=32:
            rejected.add(wid); errors.append("unknown witness"); continue
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(receipt.signature,
                WITNESS_RECEIPT_DOMAIN + u(len(wid.encode("utf-8")),32) + wid.encode("utf-8") + _digest(receipt.history_commitment) +
                _digest(receipt.genesis_commitment) + u(receipt.policy_count,32) +
                u(receipt.latest_sequence,64) + _digest(receipt.latest_policy_commitment) +
                _digest(receipt.previous_anchor_hash) + _digest(receipt.observed_anchor_hash))
        except (ValueError, InvalidSignature, OverflowError):
            rejected.add(wid); errors.append("invalid witness receipt"); continue
        accepted.add(wid)
    if equivocations: errors.append("witness equivocation detected")
    if len(accepted)<minimum_witnesses: errors.append("witness threshold not met")
    return WitnessVerification(not errors,tuple(sorted(accepted)),tuple(sorted(rejected)),
                               tuple(sorted(equivocations)),tuple(errors))


def compare_witness_observations(publication: WitnessPublication) -> tuple[tuple[str, ...], ...]:
    """Return groups of witnesses reporting different history commitments at one sequence."""
    by_sequence={}
    for receipt in publication.receipts:
        by_sequence.setdefault(receipt.latest_sequence,{}).setdefault(receipt.history_commitment,set()).add(receipt.witness_id)
    conflicts=[]
    for sequence, commitments in by_sequence.items():
        if len(commitments)>1:
            for ids in commitments.values(): conflicts.append(tuple(sorted(ids)))
    return tuple(conflicts)
