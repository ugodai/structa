"""A replayable quotient claim: the sender asserts equivalences, the receiver checks them.

The receiver derives observations from node bytes with its own function and causal
edges from the DAG. The claim is bound to the graph root through the claim_digest
field of the rewrite witnesses that realise it. Canonical form: docs/PROTOCOL.md.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Mapping

from ..dag.encoding import CanonicalEncodingError, u
from ..quotient.budget import Budget, Meter
from ..quotient.minimal_quotient import CausalContract, decide_minimal_quotient
from .transport import DEFAULT_MAX_MESSAGE_SIZE

DEFAULT_BUDGET = Budget()

MAGIC = b'STRUCTA-QUOTIENT-CLAIM\0\x02'

@dataclass(frozen=True, slots=True)
class QuotientClaim:
    """local_partitions: (name, blocks of equivalent digests).
    operation_tables: (name, rows of (left, right, result or None))."""
    local_partitions: tuple = ()
    operation_tables: tuple = ()

@dataclass(frozen=True)
class QuotientPolicy:
    """What the receiver insists a merge must preserve."""
    observe: Callable[[bytes], Mapping]
    query_fields: tuple[str, ...]
    # operation codes the merge must respect; tables come from the bundled DAG, not the sender
    operations: tuple[str, ...] = ()
    causal_contract: CausalContract = CausalContract.STRICT
    # replay budget; exceeding it is BUDGET_EXCEEDED, never a verdict
    max_nodes: int | None = DEFAULT_BUDGET.max_nodes
    max_tables: int | None = DEFAULT_BUDGET.max_tables
    max_steps: int | None = DEFAULT_BUDGET.max_steps
    max_bytes: int | None = DEFAULT_MAX_MESSAGE_SIZE
    # names and versions `observe`, whose code cannot be hashed
    policy_id: str = ''

    def __post_init__(self):
        object.__setattr__(self, 'causal_contract', CausalContract(self.causal_contract))

def _name(s):
    data = s.encode('utf-8')
    return u(len(data), 16) + data

def _digest(d):
    if not isinstance(d, bytes) or len(d) != 32: raise CanonicalEncodingError('digest must be 32 bytes')
    return d

def encode_quotient_claim(claim: QuotientClaim) -> bytes:
    """The one encoding of a claim. Singleton blocks, empty partitions and
    undefined (None) rows say nothing and are dropped; contradictions raise."""
    partitions = []
    for name, blocks in claim.local_partitions:
        blocks = sorted(b for b in (sorted(set(map(_digest, x))) for x in blocks) if len(b) > 1)
        members = [d for block in blocks for d in block]
        if len(members) != len(set(members)): raise CanonicalEncodingError('element in two blocks')
        partitions.append((name, blocks))
    for group in (partitions, claim.operation_tables):
        if len({n for n, _ in group}) != len(group): raise CanonicalEncodingError('duplicate name')
    partitions = sorted(p for p in partitions if p[1])
    out = [MAGIC, u(len(partitions), 16)]
    for name, blocks in partitions:
        out += [_name(name), u(len(blocks), 16)]
        for block in blocks: out += [u(len(block), 16), *block]
    out.append(u(len(claim.operation_tables), 16))
    for name, rows in sorted(claim.operation_tables, key=lambda t: t[0]):
        rows = sorted((_digest(a), _digest(b), _digest(r)) for a, b, r in rows if r is not None)
        if len({(a, b) for a, b, _ in rows}) != len(rows): raise CanonicalEncodingError('duplicate table row')
        out += [_name(name), u(len(rows), 32), *(a + b + r for a, b, r in rows)]
    return b''.join(out)

def decode_quotient_claim(data: bytes) -> QuotientClaim:
    if not data.startswith(MAGIC): raise CanonicalEncodingError('unsupported quotient claim')
    pos = len(MAGIC)
    def take(n):
        nonlocal pos
        if pos + n > len(data): raise CanonicalEncodingError('truncated quotient claim')
        pos += n
        return data[pos - n:pos]
    def num(bits): return int.from_bytes(take(bits // 8), 'big')
    def name(): return take(num(16)).decode('utf-8')
    partitions = tuple((name(), tuple(tuple(take(32) for _ in range(num(16))) for _ in range(num(16))))
                       for _ in range(num(16)))
    tables = tuple((name(), tuple((take(32), take(32), take(32)) for _ in range(num(32))))
                   for _ in range(num(16)))
    claim = QuotientClaim(partitions, tables)
    if pos != len(data) or encode_quotient_claim(claim) != data:
        raise CanonicalEncodingError('non-canonical quotient claim')
    return claim

def quotient_claim_digest(claim: QuotientClaim) -> bytes:
    """Put this in create_witness(..., claim_digest=...)."""
    return hashlib.sha256(encode_quotient_claim(claim)).digest()

def quotient_policy_hash(policy: QuotientPolicy) -> bytes:
    """What a sender commits to in the checkpoint. Replay bounds are not included."""
    if not policy.policy_id: raise ValueError('policy_id is required')
    out = [b'STRUCTA-QUOTIENT-POLICY-v1\0', _name(policy.policy_id)]
    for values in (policy.query_fields, policy.operations):
        values = sorted(set(values))
        out += [u(len(values), 16), *map(_name, values)]
    out.append(_name(policy.causal_contract.value))
    return hashlib.sha256(b''.join(out)).digest()

def _causal_edges(labels, parents, meter=None):
    """Label -> label edges joined by a DAG path with no other label in between."""
    edges = set()
    meter = meter or Meter()
    for child in sorted(labels):          # fixed order: the stop point is reproducible
        seen, pending = set(), list(parents[child])
        while pending:
            d = pending.pop()
            meter.charge('causal edges from DAG')
            if d in seen: continue
            seen.add(d)
            if d in labels: edges.add((d.hex(), child.hex()))
            else: pending.extend(parents[d])
    return edges

def _operation_code(encoded: bytes) -> str | None:
    # node layout: kind, schema u16, then for operations the length-prefixed code
    if encoded[0] != 3: return None
    return encoded[7:7 + int.from_bytes(encoded[3:7], 'big')].decode('utf-8')

@dataclass(frozen=True)
class OperationCoverage:
    covered: bool
    counts: tuple[tuple[str, int], ...]     # required code -> DAG nodes found
    unlisted: tuple[str, ...]               # codes present that the policy does not require
    errors: tuple[str, ...]
    tables: dict | None                     # None if a required table cannot be built

def operation_coverage(labels: set[bytes], nodes: dict[bytes, bytes], parents: dict[bytes, tuple],
                       required: tuple[str, ...]) -> OperationCoverage:
    """(left, right) -> result tables read from the DAG. A required operation is
    covered if it has at least one node and every such node is a binary row
    inside the graph carrier."""
    found = {}
    for d, encoded in nodes.items():
        code = _operation_code(encoded)
        if code is not None: found.setdefault(code, []).append(d)
    tables, errors, counts, broken = {}, [], [], False
    for code in sorted(set(required)):
        table = tables[code] = {}
        counts.append((code, len(found.get(code, ()))))
        if code not in found: errors.append(f'required operation {code!r} has no node')
        for d in found.get(code, ()):
            ps = parents[d]
            if len(ps) != 2 or not {d, *ps} <= labels:
                errors.append(f'{code!r} node is not binary or lies outside the graph'); broken = True; continue
            key = (ps[0].hex(), ps[1].hex())
            if key in table:
                errors.append(f'{code!r} has two results for one input pair'); broken = True; continue
            table[key] = d.hex()
    return OperationCoverage(not errors, tuple(counts), tuple(sorted(set(found) - set(required))),
                             tuple(errors), None if broken else tables)

def check_quotient_claim(claim: QuotientClaim, snapshot, labels: set[bytes], nodes: dict[bytes, bytes],
                         parents: dict[bytes, tuple], required_tables: dict,
                         policy: QuotientPolicy) -> tuple[str, ...]:
    """Admissibility only. Return errors; empty means the graph's merges are the
    least closure of the claim and required tables, and admissible.
    Raises BudgetExceeded if the policy's limits do not allow an answer."""
    names = {name for name, _ in claim.operation_tables} | set(required_tables)
    meter = Meter(Budget(policy.max_nodes, policy.max_tables, policy.max_steps))
    meter.size(len(labels), len(names))
    meter.charge('observe nodes', len(labels))
    carrier = tuple(sorted(d.hex() for d in labels))
    observations = {x: dict(policy.observe(nodes[bytes.fromhex(x)])) for x in carrier}
    if any(f not in o for o in observations.values() for f in policy.query_fields):
        return ('node lacks a required query field',)
    partitions = {name: {d.hex(): index for index, block in enumerate(blocks) for d in block}
                  for name, blocks in claim.local_partitions}
    tables = {name: {(a.hex(), b.hex()): r.hex() for a, b, r in rows}
              for name, rows in claim.operation_tables}
    tables.update(required_tables)
    labelled, feasible = decide_minimal_quotient(carrier, partitions, tables, observations,
                                    policy.query_fields, _causal_edges(labels, parents, meter),
                                    policy.causal_contract, meter)
    if not feasible: return ('quotient is not admissible under receiver policy',)
    classes = {}
    for element, label in labelled.items(): classes.setdefault(label, set()).add(element)
    computed = {frozenset(c) for c in classes.values()}
    discrete = {frozenset((x,)) for x in carrier}
    shapes = [{frozenset(b) for b in v.partition} for v in snapshot.vertices]
    if any(s not in (computed, discrete) for s in shapes) or computed not in shapes:
        return ('graph merges differ from the computed quotient',)
    return ()
