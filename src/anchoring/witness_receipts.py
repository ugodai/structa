"""Independent witness receipts and consistency checks."""
from __future__ import annotations

from dataclasses import dataclass

from ..dag.encoding import u
from .anchor_store import _digest
from .governance import GovernanceHistoryAnchor

# DLP-02.39: independent witness receipts and cross-witness consistency checks.
WITNESS_RECEIPT_DOMAIN = b"STRUCTA-INDEPENDENT-WITNESS-RECEIPT-v1\0"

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
    # receipts dropped for an unknown witness or bad signature; evidence of nothing
    invalid_receipts: int = 0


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
    errors=[]; accepted=set(); seen={}; equivocations=set()
    if minimum_witnesses < 1: return WitnessVerification(False,(),(),(),("invalid witness threshold",))
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    # Anyone can attach a witness ID to junk, so only validly signed receipts say
    # anything about a witness. Two different ones for one sequence conflict.
    invalid=0; invalid_ids=set()
    for receipt in publication.receipts:
        wid=receipt.witness_id
        public=trusted_witness_keys.get(wid)
        try:
            if public is None or len(public)!=32: raise ValueError("unknown witness")
            Ed25519PublicKey.from_public_bytes(public).verify(receipt.signature,
                WITNESS_RECEIPT_DOMAIN + u(len(wid.encode("utf-8")),32) + wid.encode("utf-8") + _digest(receipt.history_commitment) +
                _digest(receipt.genesis_commitment) + u(receipt.policy_count,32) +
                u(receipt.latest_sequence,64) + _digest(receipt.latest_policy_commitment) +
                _digest(receipt.previous_anchor_hash) + _digest(receipt.observed_anchor_hash))
        except (ValueError, InvalidSignature, OverflowError):
            invalid+=1; invalid_ids.add(wid); continue
        statement=(receipt.history_commitment,receipt.genesis_commitment,receipt.policy_count,
                   receipt.latest_policy_commitment,receipt.previous_anchor_hash,receipt.observed_anchor_hash)
        if seen.setdefault((wid,receipt.latest_sequence),statement)!=statement: equivocations.add(wid)
        accepted.add(wid)
    # rejected: equivocators, and IDs with nothing validly signed
    rejected=equivocations|(invalid_ids-accepted)
    accepted-=equivocations
    if equivocations: errors.append("witness equivocation detected")
    if len(accepted)<minimum_witnesses: errors.append("witness threshold not met")
    return WitnessVerification(not errors,tuple(sorted(accepted)),tuple(sorted(rejected)),
                               tuple(sorted(equivocations)),tuple(errors),invalid)


def compare_witness_observations(publication: WitnessPublication) -> tuple[tuple[str, ...], ...]:
    """Return groups of witnesses reporting different history commitments at one sequence."""
    by_sequence={}
    for receipt in publication.receipts:
        by_sequence.setdefault(receipt.latest_sequence,{}).setdefault(receipt.history_commitment,set()).add(receipt.witness_id)
    conflicts=[]
    for _sequence, commitments in by_sequence.items():
        if len(commitments)>1:
            for ids in commitments.values(): conflicts.append(tuple(sorted(ids)))
    return tuple(conflicts)
