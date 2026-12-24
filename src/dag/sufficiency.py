"""Query-relative provenance sufficiency and finite-corpus lower bounds.

This module operates on a declared finite corpus and an explicit query contract.
It does not infer a complete real-world event universe.
"""
from __future__ import annotations
from dataclasses import dataclass
from itertools import combinations
from typing import Iterable, Mapping, Any
import hashlib
from .encoding import enc

@dataclass(frozen=True, slots=True)
class SufficiencyReport:
    query_fields: tuple[str, ...]
    sufficient_fields: tuple[str, ...]
    equivalence_class_count: int
    minimum_state_bits: int
    record_count: int
    lossless_for_query: bool
    commitment: str


def _signature(record: Mapping[str, Any], fields: tuple[str, ...]) -> bytes:
    missing = [f for f in fields if f not in record]
    if missing:
        raise ValueError(f"record missing required query fields: {missing}")
    return enc({f: record[f] for f in fields})


def minimal_sufficient_fields(records: Iterable[Mapping[str, Any]], query_fields: Iterable[str]) -> SufficiencyReport:
    """Find a smallest field subset preserving all distinctions made by query_fields.

    For the supplied finite corpus, S is sufficient iff equality of S-projections
    implies equality of query projections. Exhaustive subset search is exponential
    in the number of declared query fields and intended for small audit schemas.
    """
    rows = tuple(records)
    q = tuple(dict.fromkeys(query_fields))
    if not rows:
        raise ValueError("records must not be empty")
    if not q:
        raise ValueError("query_fields must not be empty")
    full = tuple(_signature(r, q) for r in rows)
    target_partition = {v: i for i, v in enumerate(sorted(set(full)))}
    target = tuple(target_partition[v] for v in full)
    chosen = None
    for width in range(len(q) + 1):
        for subset in combinations(q, width):
            sigs = tuple(_signature(r, subset) for r in rows)
            # A sufficient encoding must not merge any records the query can distinguish.
            classes = {}
            valid = True
            for s, t in zip(sigs, target):
                if s in classes and classes[s] != t:
                    valid = False; break
                classes[s] = t
            if valid:
                chosen = subset
                break
        if chosen is not None:
            break
    assert chosen is not None
    signatures = tuple(_signature(r, chosen) for r in rows)
    class_count = len(set(full))
    manifest = enc({"query_fields": list(q), "sufficient_fields": list(chosen),
                    "corpus_signatures": sorted(set(full))})
    commitment = hashlib.sha256(b"STRUCTA-SUFFICIENCY-v1\0" + manifest).hexdigest()
    return SufficiencyReport(q, chosen, class_count, (class_count - 1).bit_length(),
                             len(rows), True, commitment)


def query_equivalent(left: Mapping[str, Any], right: Mapping[str, Any], query_fields: Iterable[str]) -> bool:
    """Whether two histories are indistinguishable to the declared query contract."""
    fields = tuple(query_fields)
    return _signature(left, fields) == _signature(right, fields)
