"""Replayable, independently checkable witnesses for partition rewrites."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Hashable

from ..quotient.partition import InvalidPartition, same_partition, validate_partition
from ..quotient.quotient_transition_graph import Partition
from .structural_invariants import (
    TransformationSystem,
    carrier,
    is_partition_coarsening,
    is_partition_refinement,
)


@dataclass(frozen=True, slots=True)
class RewriteWitness:
    system: str
    operation: str
    before: Partition
    after: Partition
    affected_relata: tuple[Hashable, ...]
    rationale: str
    # SHA-256 of the quotient claim this rewrite realises; b'' when there is none
    claim_digest: bytes = b''

@dataclass(frozen=True, slots=True)
class WitnessVerification:
    valid: bool
    operation: str
    errors: tuple[str, ...]


def infer_operation(before: Partition, after: Partition) -> str:
    validate_partition(before)
    validate_partition(after)
    if same_partition(before, after):
        return "identity"
    same = carrier(before) == carrier(after)
    if same and is_partition_coarsening(before, after):
        return "merge"
    if same and is_partition_refinement(before, after):
        return "split"
    if not same:
        return "carrier_change"
    return "repartition"


def _affected_by_partition_rewrite(before: Partition, after: Partition, operation: str) -> set[Hashable]:
    if operation == "merge":
        result=set()
        source={x:i for i, block in enumerate(before) for x in block}
        for target_block in after:
            if len({source[x] for x in target_block if x in source}) > 1:
                result.update(target_block)
        return result
    if operation == "split":
        result=set()
        target={x:i for i, block in enumerate(after) for x in block}
        for source_block in before:
            if len({target[x] for x in source_block if x in target}) > 1:
                result.update(source_block)
        return result
    return set()


def create_witness(before: Partition, after: Partition,
                   system: TransformationSystem, rationale: str = "",
                   claim_digest: bytes = b'') -> RewriteWitness:
    operation = infer_operation(before, after)
    before_carrier, after_carrier = carrier(before), carrier(after)
    affected = tuple(sorted(before_carrier ^ after_carrier, key=repr))
    if operation in ("merge", "split"):
        affected = tuple(sorted(_affected_by_partition_rewrite(before, after, operation), key=repr))
    return RewriteWitness(system.name, operation, before, after, affected, rationale, claim_digest)


def verify_witness(witness: RewriteWitness, system: TransformationSystem) -> WitnessVerification:
    try:
        validate_partition(witness.before)
        validate_partition(witness.after)
    except InvalidPartition as e:
        return WitnessVerification(False, "invalid", (f"invalid partition: {e}",))
    errors=[]
    if witness.system != system.name:
        errors.append("transformation system mismatch")
    actual = infer_operation(witness.before, witness.after)
    if witness.operation != actual:
        errors.append("operation label does not match before/after partitions")
    same = carrier(witness.before) == carrier(witness.after)
    if system.preserves_carrier and not same:
        errors.append("carrier changed under carrier-preserving system")
    elif not same and not (system.allows_add or system.allows_remove):
        errors.append("carrier change is not permitted")
    if same and actual == "merge" and not system.allows_merge:
        errors.append("merge is not permitted")
    if same and actual == "split" and not system.allows_split:
        errors.append("split is not permitted")
    if actual == "repartition":
        errors.append("transition is neither a pure merge nor a pure split")
    if actual == "carrier_change":
        removed = carrier(witness.before) - carrier(witness.after)
        added = carrier(witness.after) - carrier(witness.before)
        if removed and not system.allows_remove:
            errors.append("relatum removal is not permitted")
        if added and not system.allows_add:
            errors.append("relatum addition is not permitted")
        if not (system.allows_merge or system.allows_split) and not same_partition(witness.before, witness.after):
            errors.append("partition rewrites are not permitted")
    expected_affected = set(witness.affected_relata)
    if actual == "carrier_change":
        actual_affected = carrier(witness.before) ^ carrier(witness.after)
    elif actual in ("merge", "split"):
        actual_affected = _affected_by_partition_rewrite(witness.before, witness.after, actual)
    else:
        actual_affected=set()
    if expected_affected != actual_affected:
        errors.append("affected relata do not match the rewrite")
    return WitnessVerification(not errors, actual, tuple(errors))
