"""Self-contained evidence bundle: DAG nodes, witnessed graph, checkpoint, graph receipts.

Every graph label must be the hex digest of a bundled DAG node. The quotient is
replayed only when the receiver passes a QuotientPolicy. Nothing here shows the
content is true.
"""
from __future__ import annotations
from dataclasses import dataclass
from ..anchoring import checkpoints as cp
from ..anchoring.graph_receipts import (GraphReceipt, encode_graph_receipt, decode_graph_receipt,
    verify_graph_receipts)
from ..dag.encoding import CanonicalEncodingError, u
from ..dag.nodes import digest
from ..dag.verify import validate_node_encoding
from ..witness.graph_integrity import (GraphSnapshot, IntegrityManifest, encode_graph_snapshot,
    decode_graph_snapshot, encode_integrity_manifest, decode_integrity_manifest, verify_graph_snapshot)
from .spcp import MAX_PAYLOAD
from ..quotient.minimal_quotient import CausalContract
from .quotient_claim import (QuotientClaim, QuotientPolicy, encode_quotient_claim,
    decode_quotient_claim, check_quotient_claim, quotient_rationale)

MAGIC = b'STRUCTA-EVIDENCE-BUNDLE\0\x02'
MAX_BUNDLE_SIZE = MAX_PAYLOAD - 1  # one SecureLink message, minus its kind byte

@dataclass(frozen=True, slots=True)
class BundleVerification:
    """Contents are filled in only when valid."""
    valid: bool
    errors: tuple[str, ...]
    nodes: tuple[bytes, ...] = ()
    snapshot: GraphSnapshot | None = None
    checkpoint: cp.AnchorCheckpoint | None = None
    quotient_checked: bool = False
    # which contract the replay applied; None when nothing was replayed
    causal_contract: CausalContract | None = None
    invalid_receipts: int = 0  # dropped; they neither count nor disqualify

def _labels(snapshot: GraphSnapshot) -> set[bytes]:
    partitions = [v.partition for v in snapshot.vertices]
    for edge in snapshot.edges:
        partitions += [edge.witness.before, edge.witness.after, (edge.witness.affected_relata,)]
    labels = set()
    for partition in partitions:
        for block in partition:
            for label in block:
                if not isinstance(label, str) or len(label) != 64 or label != label.lower():
                    raise ValueError('graph label is not a node digest')
                labels.add(bytes.fromhex(label))
    if not labels: raise ValueError('graph references no nodes')
    return labels

def _closure(labels: set[bytes], parents_of) -> set[bytes]:
    seen, pending = set(), list(labels)
    while pending:
        d = pending.pop()
        if d not in seen:
            seen.add(d); pending.extend(parents_of(d))
    return seen

def _blob(b: bytes) -> bytes: return u(len(b), 32) + b

def _encode(snapshot, manifest, checkpoint, claim, receipts, nodes) -> bytes:
    return b''.join([MAGIC, _blob(snapshot), _blob(manifest), _blob(checkpoint), _blob(claim),
        u(len(receipts), 16), *map(_blob, receipts), u(len(nodes), 32), *map(_blob, nodes)])

def build_evidence_bundle(store, snapshot: GraphSnapshot, manifest: IntegrityManifest,
                          signed: cp.SignedAnchorCheckpoint, receipts: tuple[GraphReceipt, ...],
                          claim: QuotientClaim | None = None) -> bytes:
    """store: a DagStore holding every referenced node and its ancestors."""
    digests = sorted(_closure(_labels(snapshot), store.parents_of))
    data = _encode(encode_graph_snapshot(snapshot), encode_integrity_manifest(manifest),
        cp.encode_signed_anchor_checkpoint(signed), b'' if claim is None else encode_quotient_claim(claim),
        [raw for _, raw in sorted({(r.witness_id, encode_graph_receipt(r)) for r in receipts})],
        [store.get_encoded(d) for d in digests])
    if len(data) > MAX_BUNDLE_SIZE: raise ValueError('bundle exceeds one link message')
    return data

def _split(data: bytes):
    if not isinstance(data, bytes) or len(data) > MAX_BUNDLE_SIZE or not data.startswith(MAGIC):
        raise CanonicalEncodingError('unsupported or oversized bundle')
    pos = len(MAGIC)
    def take(n):
        nonlocal pos
        if pos + n > len(data): raise CanonicalEncodingError('truncated bundle')
        pos += n
        return data[pos - n:pos]
    def num(bits): return int.from_bytes(take(bits // 8), 'big')
    def blob(): return take(num(32))
    head = blob(), blob(), blob(), blob()
    receipts = [blob() for _ in range(num(16))]
    nodes = [blob() for _ in range(num(32))]
    if pos != len(data): raise CanonicalEncodingError('trailing bundle bytes')
    return (*head, receipts, nodes)

def verify_evidence_bundle(data: bytes, anchor_trust: cp.AnchorTrustStore,
                           trusted_witness_keys: dict[str, bytes], minimum_witnesses: int = 1,
                           quotient_policy: QuotientPolicy | None = None) -> BundleVerification:
    def fail(*errors): return BundleVerification(False, errors)
    try:
        raw_snapshot, raw_manifest, raw_checkpoint, raw_claim, raw_receipts, raw_nodes = _split(data)
        snapshot = decode_graph_snapshot(raw_snapshot)
        if encode_graph_snapshot(snapshot) != raw_snapshot: return fail('non-canonical snapshot')
        manifest = decode_integrity_manifest(raw_manifest)
        graph = verify_graph_snapshot(snapshot, manifest)
        if not graph.valid: return fail(*graph.errors)
        signed = cp.decode_signed_anchor_checkpoint(raw_checkpoint)
        if not cp.verify_signed_anchor_checkpoint(signed, anchor_trust): return fail('untrusted checkpoint')
        c = signed.checkpoint
        if (c.graph_root, c.snapshot_hash) != (manifest.graph_root, manifest.snapshot_hash):
            return fail('checkpoint is for another graph')
        receipts = tuple(map(decode_graph_receipt, raw_receipts))
        order = [(r.witness_id, raw) for r, raw in zip(receipts, raw_receipts)]
        if order != sorted(set(order)): return fail('receipts not unique and ordered')
        attested = verify_graph_receipts(c, receipts, trusted_witness_keys, minimum_witnesses)
        if not attested.valid: return fail(*attested.errors)
        parents = {}
        for node in raw_nodes: parents[digest(node)] = validate_node_encoding(node)[1]
        if list(parents) != sorted(parents) or len(parents) != len(raw_nodes):
            return fail('nodes not unique and ordered')
        labels = _labels(snapshot)
        if _closure(labels, parents.__getitem__) != set(parents): return fail('unreferenced node in bundle')
        claim = decode_quotient_claim(raw_claim) if raw_claim else None
        # binding is checked even when the receiver does not replay the audit
        bound = {e.witness.rationale for e in snapshot.edges if e.witness.rationale.startswith('quotient:')}
        if bound != (set() if claim is None else {quotient_rationale(claim)}):
            return fail('claim is not the one bound into the witnessed graph')
        if quotient_policy is not None:
            if claim is None: return fail('receiver requires a quotient claim')
            errors = check_quotient_claim(claim, snapshot, labels, {digest(n): n for n in raw_nodes},
                                          parents, quotient_policy)
            if errors: return fail(*errors)
    except KeyError:
        return fail('referenced node missing from bundle')
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError) as e:
        return fail(f'malformed bundle: {e}')
    return BundleVerification(True, (), tuple(raw_nodes), snapshot, c, quotient_policy is not None,
        None if quotient_policy is None else quotient_policy.causal_contract,
        attested.invalid_receipts)
