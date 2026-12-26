"""Executable witnesses for provenance non-recoverability claims.

The results here are mathematical model checks over finite examples, not a
proof of SHA-256 collision resistance or of facts about an external event world.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .provenance import RECORD_DOMAIN, ProvenanceRecord


@dataclass(frozen=True, slots=True)
class History:
    """One explanatory history attached to an otherwise fixed StructA node."""
    event_id: str
    node_digest: str
    event_kind: str
    source_ref: str
    detail: str

    def record(self) -> ProvenanceRecord:
        return ProvenanceRecord.create(
            self.event_id, self.node_digest, self.event_kind,
            source_refs=(self.source_ref,), details={"detail": self.detail}
        )

    @property
    def commitment(self) -> str:
        return hashlib.sha256(RECORD_DOMAIN + self.record().canonical_bytes).hexdigest()


@dataclass(frozen=True, slots=True)
class NonRecoverabilityWitness:
    same_node_state: bool
    histories_distinct: bool
    commitments_distinct: bool
    records_reconstructible_from_commitment_alone: bool
    explanation: str


def construct_witness(node_digest: str) -> NonRecoverabilityWitness:
    """Construct H1 != H2 with the same node state but different provenance."""
    h1 = History("event-1", node_digest, "created", "source:A", "approved")
    h2 = History("event-1", node_digest, "created", "source:B", "imported")
    # Both histories point to exactly the same immutable node. Their explanatory
    # metadata is outside the node's canonical bytes.
    same_node = h1.node_digest == h2.node_digest
    distinct = h1 != h2
    c1, c2 = h1.commitment, h2.commitment
    return NonRecoverabilityWitness(
        same_node_state=same_node,
        histories_distinct=distinct,
        commitments_distinct=(c1 != c2),
        records_reconstructible_from_commitment_alone=False,
        explanation=(
            "The node digest identifies the same node in both cases. The two "
            "external histories differ. A commitment can bind a supplied record, "
            "but the digest alone contains no decoding information that recreates "
            "the record; the archive or another copy is required."
        ),
    )


def minimum_state_bits(history_count: int) -> int:
    """Pigeonhole lower bound for an injective encoding of N histories."""
    if isinstance(history_count, bool) or not isinstance(history_count, int) or history_count < 1:
        raise ValueError("history_count must be a positive integer")
    return (history_count - 1).bit_length()
