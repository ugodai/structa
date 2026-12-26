"""Governance policy, history, genesis trust and history anchors."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..dag.encoding import u
from .anchor_store import ZERO_HASH, _digest
from .checkpoints import (
    AnchorCheckpoint,
    ForkComparison,
    encode_anchor_checkpoint,
    verify_anchor_checkpoint,
)
from .keys import KeyRegistry, verify_key_registry

# DLP-02.36: canonical, immutable governance-policy commitments. Policy-bound
# signatures authenticate both the checkpoint and the exact policy commitment.
GOVERNANCE_POLICY_DOMAIN = b"STRUCTA-GOVERNANCE-POLICY-v1\0"
GOVERNED_SIGNATURE_DOMAIN = b"STRUCTA-GOVERNED-ANCHOR-CHECKPOINT-v1\0"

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
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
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
POLICY_TRANSITION_DOMAIN = b"STRUCTA-GOVERNANCE-POLICY-TRANSITION-v1\0"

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
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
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
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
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
GOVERNANCE_GENESIS_DOMAIN = b"STRUCTA-GOVERNANCE-GENESIS-TRUST-v1\0"
GOVERNANCE_HISTORY_ANCHOR_DOMAIN = b"STRUCTA-GOVERNANCE-HISTORY-ANCHOR-v1\0"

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
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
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
