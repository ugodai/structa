"""A replayable quotient claim: the sender asserts equivalences, the receiver checks them.

The receiver derives observations from node bytes with its own function and causal
edges from the DAG. The claim is signed through the witness rationale that carries
its hash.
"""
from __future__ import annotations
import hashlib
from dataclasses import dataclass
from typing import Callable, Mapping
from ..dag.encoding import CanonicalEncodingError, u
from ..quotient.minimal_quotient import CausalContract, decide_minimal_quotient

MAGIC = b'STRUCTA-QUOTIENT-CLAIM\0\x01'
# default replay bounds; a receiver may set its own in QuotientPolicy
MAX_CARRIER = 20_000
MAX_TABLES = 64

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
    max_carrier: int = MAX_CARRIER
    max_tables: int = MAX_TABLES

    def __post_init__(self):
        object.__setattr__(self, 'causal_contract', CausalContract(self.causal_contract))

def _name(s):
    data = s.encode('utf-8')
    return u(len(data), 16) + data

def _digest(d):
    if not isinstance(d, bytes) or len(d) != 32: raise CanonicalEncodingError('digest must be 32 bytes')
    return d

def encode_quotient_claim(claim: QuotientClaim) -> bytes:
    out = [MAGIC, u(len(claim.local_partitions), 16)]
    for name, blocks in sorted(claim.local_partitions):
        blocks = sorted(sorted(set(b)) for b in blocks)
        out += [_name(name), u(len(blocks), 16)]
        for block in blocks: out += [u(len(block), 16), *map(_digest, block)]
    out.append(u(len(claim.operation_tables), 16))
    for name, rows in sorted(claim.operation_tables):
        out += [_name(name), u(len(rows), 32)]
        for a, b, r in sorted(rows, key=lambda x: (x[0], x[1])):
            out += [_digest(a), _digest(b), b'\0' if r is None else b'\1' + _digest(r)]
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
    def row():
        a, b, flag = take(32), take(32), num(8)
        return a, b, take(32) if flag else None
    tables = tuple((name(), tuple(row() for _ in range(num(32)))) for _ in range(num(16)))
    claim = QuotientClaim(partitions, tables)
    if pos != len(data) or encode_quotient_claim(claim) != data:
        raise CanonicalEncodingError('non-canonical quotient claim')
    for group in (partitions, tables):
        if len({n for n, _ in group}) != len(group): raise CanonicalEncodingError('duplicate name')
    for _, rows in tables:
        if len({(a, b) for a, b, _ in rows}) != len(rows): raise CanonicalEncodingError('duplicate table row')
    return claim

def quotient_rationale(claim: QuotientClaim) -> str:
    """Put this in the rewrite witness so checkpoint and receipts cover the claim."""
    return 'quotient:' + hashlib.sha256(encode_quotient_claim(claim)).hexdigest()

def _causal_edges(labels, parents):
    """Label -> label edges joined by a DAG path with no other label in between."""
    edges = set()
    for child in labels:
        seen, pending = set(), list(parents[child])
        while pending:
            d = pending.pop()
            if d in seen: continue
            seen.add(d)
            if d in labels: edges.add((d.hex(), child.hex()))
            else: pending.extend(parents[d])
    return edges

def _operation_table(code, labels, nodes, parents):
    """(left, right) -> result, read from DAG Operation nodes with this code."""
    table = {}
    for d, encoded in nodes.items():
        # node layout: kind, schema u16, then for operations the length-prefixed code
        if encoded[0] != 3 or encoded[7:7 + int.from_bytes(encoded[3:7], 'big')] != code.encode('utf-8'):
            continue
        ps = parents[d]
        if len(ps) != 2 or not {d, *ps} <= labels: raise ValueError(f'{code!r} node is not binary or lies outside the graph')
        key = (ps[0].hex(), ps[1].hex())
        if key in table: raise ValueError(f'{code!r} has two results for one input pair')
        table[key] = d.hex()
    return table

def check_quotient_claim(claim: QuotientClaim, snapshot, labels: set[bytes], nodes: dict[bytes, bytes],
                         parents: dict[bytes, tuple], policy: QuotientPolicy) -> tuple[str, ...]:
    """Return errors; empty means the graph's merges follow from the claim and policy."""
    names = {name for name, _ in claim.operation_tables} | set(policy.operations)
    if len(labels) > policy.max_carrier or len(names) > policy.max_tables:
        return ('quotient claim too large to replay',)
    carrier = tuple(sorted(d.hex() for d in labels))
    observations = {x: dict(policy.observe(nodes[bytes.fromhex(x)])) for x in carrier}
    if any(f not in o for o in observations.values() for f in policy.query_fields):
        return ('node lacks a required query field',)
    partitions = {}
    for name, blocks in claim.local_partitions:
        partitions[name] = {}
        for index, block in enumerate(blocks):
            for d in block:
                if d.hex() in partitions[name]: return ('element in two blocks',)
                partitions[name][d.hex()] = index
    tables = {name: {(a.hex(), b.hex()): None if r is None else r.hex() for a, b, r in rows}
              for name, rows in claim.operation_tables}
    for code in policy.operations:
        tables[code] = _operation_table(code, labels, nodes, parents)
    labelled, feasible = decide_minimal_quotient(carrier, partitions, tables, observations,
                                    policy.query_fields, _causal_edges(labels, parents),
                                    policy.causal_contract)
    if not feasible: return ('quotient is not admissible under receiver policy',)
    classes = {}
    for element, label in labelled.items(): classes.setdefault(label, set()).add(element)
    computed = {frozenset(c) for c in classes.values()}
    discrete = {frozenset((x,)) for x in carrier}
    shapes = {v.vertex_id: {frozenset(b) for b in v.partition} for v in snapshot.vertices}
    if any(s not in (computed, discrete) for s in shapes.values()) or computed not in shapes.values():
        return ('graph merges differ from the computed quotient',)
    rationale = quotient_rationale(claim)
    for edge in snapshot.edges:
        if shapes[edge.target] == computed and edge.witness.rationale == rationale: return ()
    return ('claim is not the one bound into the witnessed graph',)
