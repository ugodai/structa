"""Anchor key lifecycle and threshold authorization."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..dag.encoding import u
from .anchor_store import ZERO_HASH, _digest
from .checkpoints import (
    AnchorCheckpoint,
    AnchorTrustStore,
    SignedAnchorCheckpoint,
    sign_anchor_checkpoint,
    verify_anchor_checkpoint,
    verify_signed_anchor_checkpoint,
)

# Ed25519 checkpoint primitive. Registry state is caller-managed and must itself
# be distributed/retained according to an explicit trust policy.
KEY_EVENT_DOMAIN = b"STRUCTA-ANCHOR-KEY-EVENT-v1\0"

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
