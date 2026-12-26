"""Deterministic witness gossip and evidence reconciliation primitives.

This module defines signed protocol messages and local reconciliation; it does
not implement sockets, peer discovery, scheduling, or consensus.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..anchoring.anchor_store import _digest
from ..anchoring.witness_receipts import (
    WitnessPublication,
    WitnessReceipt,
    verify_witness_publication,
)
from ..dag.encoding import raw, u

ANNOUNCEMENT_DOMAIN = b"STRUCTA-WITNESS-ANCHOR-ANNOUNCEMENT-v1\0"
EVIDENCE_DOMAIN = b"STRUCTA-WITNESS-EVIDENCE-BUNDLE-v1\0"

@dataclass(frozen=True, slots=True)
class AnchorAnnouncement:
    witness_id: str
    sequence: int
    history_commitment: str
    genesis_commitment: str
    previous_anchor_hash: str
    anchor_hash: str
    signature: bytes


def _announcement_message(witness_id, sequence, history_commitment, genesis_commitment, previous_anchor_hash, anchor_hash):
    wid = raw(witness_id)
    return (ANNOUNCEMENT_DOMAIN + u(len(wid), 32) + wid + u(sequence, 64) +
            _digest(history_commitment) + _digest(genesis_commitment) +
            _digest(previous_anchor_hash) + _digest(anchor_hash))


def create_anchor_announcement(receipt: WitnessReceipt, private_key: Ed25519PrivateKey) -> AnchorAnnouncement:
    if not isinstance(private_key, Ed25519PrivateKey): raise TypeError("expected Ed25519PrivateKey")
    if not receipt.witness_id or receipt.latest_sequence < 1: raise ValueError("invalid receipt")
    msg = _announcement_message(receipt.witness_id, receipt.latest_sequence, receipt.history_commitment,
        receipt.genesis_commitment, receipt.previous_anchor_hash, receipt.observed_anchor_hash)
    return AnchorAnnouncement(receipt.witness_id, receipt.latest_sequence, receipt.history_commitment,
        receipt.genesis_commitment, receipt.previous_anchor_hash, receipt.observed_anchor_hash, private_key.sign(msg))


def verify_announcement(message: AnchorAnnouncement, trusted_keys: dict[str, bytes]) -> bool:
    try:
        key = trusted_keys.get(message.witness_id)
        if key is None or len(key) != 32 or message.sequence < 1: return False
        Ed25519PublicKey.from_public_bytes(key).verify(message.signature, _announcement_message(
            message.witness_id, message.sequence, message.history_commitment, message.genesis_commitment,
            message.previous_anchor_hash, message.anchor_hash))
        return True
    except (ValueError, TypeError, InvalidSignature, OverflowError): return False

@dataclass(frozen=True, slots=True)
class GossipBatch:
    announcements: tuple[AnchorAnnouncement, ...] = ()
    receipts: tuple[WitnessReceipt, ...] = ()

@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    valid_announcements: tuple[AnchorAnnouncement, ...]
    rejected_witnesses: tuple[str, ...]
    divergent_sequences: tuple[int, ...]
    parent_link_conflicts: tuple[int, ...]
    equivocations: tuple[str, ...]
    accepted_witnesses: tuple[str, ...]
    errors: tuple[str, ...]
    invalid_evidence: int = 0  # dropped announcements and receipts

    @property
    def ok(self) -> bool:
        return not (self.errors or self.divergent_sequences
                    or self.parent_link_conflicts or self.equivocations)


def reconcile_gossip(batch: GossipBatch, trusted_keys: dict[str, bytes], minimum_receipts: int = 1) -> ReconciliationReport:
    valid=[]; invalid_ids=set(); invalid=0; by_position={}; conflicting=set(); by_sequence={}; parent_conflicts=set()
    for a in batch.announcements:
        if not verify_announcement(a, trusted_keys): invalid_ids.add(a.witness_id); invalid+=1; continue
        valid.append(a)
        statement=(a.history_commitment,a.genesis_commitment,a.previous_anchor_hash,a.anchor_hash)
        if by_position.setdefault((a.witness_id,a.sequence),statement)!=statement:
            conflicting.add(a.witness_id)
        by_sequence.setdefault(a.sequence,set()).add((a.history_commitment,a.anchor_hash))
    # A sequence may have only one parent hash for a given preceding sequence.
    for seq in {a.sequence for a in valid}:
        parents={a.previous_anchor_hash for a in valid if a.sequence==seq}
        if len(parents)>1: parent_conflicts.add(seq)
    publication=WitnessPublication(batch.receipts)
    verification=verify_witness_publication(publication,trusted_keys,minimum_receipts)
    equivocations=set(verification.equivocations)
    # Conflicting announcements are equivocation even if receipts are absent.
    equivocations.update(conflicting)
    divergent=tuple(sorted(seq for seq,values in by_sequence.items() if len(values)>1))
    accepted=tuple(sorted(set(verification.accepted_witnesses)-equivocations))
    # an ID is rejected only if it equivocated or has no validly signed receipt
    unsupported=(invalid_ids|set(verification.rejected_witnesses))-set(accepted)-{a.witness_id for a in valid}
    rejected=equivocations|unsupported
    errors=list(verification.errors)
    # announcement conflicts can disqualify a witness whose receipt passed on its own
    if len(accepted)<minimum_receipts and "witness threshold not met" not in errors:
        errors.append("witness threshold not met")
    return ReconciliationReport(tuple(sorted(valid,key=lambda a:(a.sequence,a.witness_id,a.history_commitment,a.anchor_hash))),
        tuple(sorted(rejected)),divergent,tuple(sorted(parent_conflicts)),tuple(sorted(equivocations)),
        accepted,tuple(errors),invalid+verification.invalid_receipts)

@dataclass(frozen=True, slots=True)
class ConnectivitySnapshot:
    witness_id: str
    configured_peers: tuple[str, ...]
    reachable_peers: tuple[str, ...]

@dataclass(frozen=True, slots=True)
class PartitionReport:
    isolated_witnesses: tuple[str, ...]
    asymmetric_links: tuple[tuple[str,str], ...]
    unreachable_pairs: tuple[tuple[str,str], ...]


def detect_partition(snapshots: tuple[ConnectivitySnapshot, ...]) -> PartitionReport:
    known={s.witness_id for s in snapshots}; reach={s.witness_id:set(s.reachable_peers) for s in snapshots}
    isolated=tuple(sorted(w for w,peers in reach.items() if not (peers & known)))
    asym=set(); unreachable=set()
    for s in snapshots:
        for peer in s.configured_peers:
            if peer not in known: continue
            if peer not in reach[s.witness_id]: unreachable.add(tuple(sorted((s.witness_id,peer))))
            elif s.witness_id not in reach.get(peer,set()): asym.add((s.witness_id,peer))
    return PartitionReport(isolated,tuple(sorted(asym)),tuple(sorted(unreachable)))

@dataclass(frozen=True, slots=True)
class EvidenceBundle:
    announcement_hashes: tuple[str, ...]
    receipt_fingerprints: tuple[str, ...]
    bundle_hash: str


def aggregate_evidence(batch: GossipBatch) -> EvidenceBundle:
    ah=sorted({hashlib.sha256(_announcement_message(a.witness_id,a.sequence,a.history_commitment,a.genesis_commitment,a.previous_anchor_hash,a.anchor_hash)+a.signature).hexdigest() for a in batch.announcements})
    rh=sorted({hashlib.sha256(EVIDENCE_DOMAIN+raw(r.witness_id)+_digest(r.history_commitment)+u(r.latest_sequence,64)+_digest(r.observed_anchor_hash)+r.signature).hexdigest() for r in batch.receipts})
    payload=EVIDENCE_DOMAIN+u(len(ah),32)+b''.join(_digest(x) for x in ah)+u(len(rh),32)+b''.join(_digest(x) for x in rh)
    return EvidenceBundle(tuple(ah),tuple(rh),hashlib.sha256(payload).hexdigest())
