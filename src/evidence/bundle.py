"""Self-contained evidence bundle: DAG nodes, witnessed graph, checkpoint, graph receipts.

Every graph label must be the hex digest of a bundled DAG node. A bundle is
accepted only for the graph, epoch, challenge and policy the receiver expects.
Nothing here shows that the content is true. Protocol: docs/PROTOCOL.md.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..anchoring import checkpoints as cp
from ..anchoring.context import dag_root
from ..anchoring.graph_receipts import (
    GraphReceipt,
    decode_graph_receipt,
    encode_graph_receipt,
    verify_graph_receipts,
)
from ..dag.encoding import CanonicalEncodingError, u
from ..dag.nodes import digest
from ..dag.verify import validate_node_encoding
from ..quotient.budget import BUDGET_EXCEEDED, BudgetExceeded, StopPoint
from ..quotient.minimal_quotient import CausalContract
from ..quotient.relations import is_acyclic
from ..witness.graph_integrity import (
    GraphSnapshot,
    IntegrityManifest,
    decode_graph_snapshot,
    decode_integrity_manifest,
    encode_graph_snapshot,
    encode_integrity_manifest,
    verify_graph_snapshot,
)
from .challenge import BundleExpectation, ChallengeStore
from .quotient_claim import (
    QuotientClaim,
    QuotientPolicy,
    check_quotient_claim,
    decode_quotient_claim,
    encode_quotient_claim,
    operation_coverage,
    quotient_claim_digest,
    quotient_policy_hash,
)
from .transport import DEFAULT_MAX_MESSAGE_SIZE

MAGIC = b'STRUCTA-EVIDENCE-BUNDLE\0\x03'
# default limit; a receiver sets its own with QuotientPolicy.max_bytes
MAX_BUNDLE_SIZE = DEFAULT_MAX_MESSAGE_SIZE

@dataclass(frozen=True, slots=True)
class BundleVerification:
    """Three independent answers. None means the question could not be evaluated.
    Contents are filled in only when the bundle is valid."""
    structure_valid: bool                   # encodings, hashes, signatures, acyclicity, context
    admissible: bool | None                 # quotient under the receiver's causal contract
    policy_coverage: bool | None            # every required operation is present and usable
    errors: tuple[str, ...]
    causal_contract: CausalContract | None = None
    operation_counts: tuple[tuple[str, int], ...] = ()
    unlisted_operations: tuple[str, ...] = ()
    invalid_receipts: int = 0               # dropped; they neither count nor disqualify
    nodes: tuple[bytes, ...] = ()
    snapshot: GraphSnapshot | None = None
    checkpoint: cp.AnchorCheckpoint | None = None
    budget: StopPoint | None = None         # set when the replay ran out of budget

    @property
    def status(self) -> str:
        if self.valid: return 'VALID'
        # an oversized bundle is refused unread, so its structure is unknown, not wrong
        unread = self.budget is not None and self.budget.limit == 'max_bytes'
        return BUDGET_EXCEEDED if self.budget and (self.structure_valid or unread) else 'INVALID'

    @property
    def valid(self) -> bool:
        return self.structure_valid is True and self.admissible is True and self.policy_coverage is True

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

def bundle_dag_root(store, snapshot: GraphSnapshot) -> bytes:
    """Root over the nodes a bundle of this snapshot carries; goes into the context."""
    return dag_root(_closure(_labels(snapshot), store.parents_of))

def build_evidence_bundle(store, snapshot: GraphSnapshot, manifest: IntegrityManifest,
                          signed: cp.SignedAnchorCheckpoint, receipts: tuple[GraphReceipt, ...],
                          claim: QuotientClaim, max_bytes: int = MAX_BUNDLE_SIZE) -> bytes:
    """store: a DagStore holding every referenced node and its ancestors."""
    if signed.checkpoint.context is None: raise ValueError('checkpoint has no context')
    digests = sorted(_closure(_labels(snapshot), store.parents_of))
    data = _encode(encode_graph_snapshot(snapshot), encode_integrity_manifest(manifest),
        cp.encode_signed_anchor_checkpoint(signed), encode_quotient_claim(claim),
        [raw for _, raw in sorted({(r.witness_id, encode_graph_receipt(r)) for r in receipts})],
        [store.get_encoded(d) for d in digests])
    if len(data) > max_bytes: raise ValueError(f'bundle of {len(data)} bytes exceeds {max_bytes}')
    return data

def _split(data: bytes):
    if not isinstance(data, bytes) or not data.startswith(MAGIC):
        raise CanonicalEncodingError('unsupported bundle')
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

def _binding_errors(snapshot: GraphSnapshot, claim: QuotientClaim) -> list[str]:
    """The claim digest must sit in the witness of every rewrite that touches a
    merge. Witness hashes feed transition commitments, which feed the graph root."""
    expected = quotient_claim_digest(claim)
    merged = [any(len(block) > 1 for block in v.partition) for v in snapshot.vertices]
    errors, bound, reached = [], False, set()
    for i, edge in enumerate(snapshot.edges):
        found = edge.witness.claim_digest
        if found == expected:
            bound = True; reached.add(edge.target)
        elif found or merged[edge.source] or merged[edge.target]:
            errors.append(f'edge {i}: witness is not bound to the claim')
    if not bound: errors.append('claim is not bound into the witnessed graph')
    if any(m and i not in reached for i, m in enumerate(merged)):
        errors.append('a merged vertex is not reached by a claim-bound witness')
    return errors

def verify_evidence_bundle(data: bytes, anchor_trust: cp.AnchorTrustStore,
                           trusted_witness_keys: dict[str, bytes], policy: QuotientPolicy,
                           expect: BundleExpectation, minimum_witnesses: int = 1,
                           challenges: ChallengeStore | None = None) -> BundleVerification:
    """With `challenges`, an accepted bundle uses up its nonce and cannot be accepted again."""
    policy_hash = quotient_policy_hash(policy)
    errors, admissible, coverage, invalid, stopped = [], None, None, 0, None
    if policy.max_bytes is not None and isinstance(data, bytes) and len(data) > policy.max_bytes:
        stop = StopPoint('max_bytes', 'input', len(data), len(data), policy.max_bytes)
        return BundleVerification(False, None, None, (str(BudgetExceeded(stop)),),
                                  policy.causal_contract, budget=stop)
    structure = False
    try:
        raw_snapshot, raw_manifest, raw_checkpoint, raw_claim, raw_receipts, raw_nodes = _split(data)
        snapshot = decode_graph_snapshot(raw_snapshot)
        if encode_graph_snapshot(snapshot) != raw_snapshot: errors.append('non-canonical snapshot')
        manifest = decode_integrity_manifest(raw_manifest)
        signed = cp.decode_signed_anchor_checkpoint(raw_checkpoint)
        claim = decode_quotient_claim(raw_claim)
        receipts = tuple(map(decode_graph_receipt, raw_receipts))
        parents = {digest(n): validate_node_encoding(n)[1] for n in raw_nodes}

        # the model: a consistent graph over exactly the bundled nodes
        model_errors = []
        if list(parents) != sorted(parents) or len(parents) != len(raw_nodes):
            model_errors.append('nodes not unique and ordered')
        if not is_acyclic(tuple(parents), [(c, p) for c, ps in parents.items() for p in ps if p in parents]):
            model_errors.append('DAG has a cycle')
        model_errors += verify_graph_snapshot(snapshot, manifest).errors
        labels = _labels(snapshot)
        if _closure(labels, parents.__getitem__) != set(parents): model_errors.append('unreferenced node in bundle')
        errors += model_errors

        # integrity and trust
        c = signed.checkpoint
        if not cp.verify_signed_anchor_checkpoint(signed, anchor_trust): errors.append('untrusted checkpoint')
        if (c.graph_root, c.snapshot_hash) != (manifest.graph_root, manifest.snapshot_hash):
            errors.append('checkpoint is for another graph')
        context = c.context
        if context is None:
            errors.append('context: checkpoint has none')
        else:
            for name, got, wanted in (('graph_id', c.graph_id, expect.graph_id), ('epoch', context.epoch, expect.epoch),
                    ('nonce', context.nonce, expect.nonce), ('policy_hash', context.policy_hash, policy_hash),
                    ('dag_root', context.dag_root, dag_root(parents))):
                if got != wanted: errors.append(f'context: {name} mismatch')
        order = [(r.witness_id, raw) for r, raw in zip(receipts, raw_receipts)]
        if order != sorted(set(order)): errors.append('receipts not unique and ordered')
        attested = verify_graph_receipts(c, receipts, trusted_witness_keys, minimum_witnesses)
        errors += attested.errors; invalid = attested.invalid_receipts
        errors += _binding_errors(snapshot, claim)
        structure = not errors

        # meaning: evaluated whenever the model is consistent, whoever signed it
        counts, unlisted = (), ()
        if not model_errors:
            nodes = {digest(n): n for n in raw_nodes}
            found = operation_coverage(labels, nodes, parents, policy.operations)
            coverage, counts, unlisted = found.covered, found.counts, found.unlisted
            errors += found.errors
            if found.tables is not None:
                try:
                    problems = check_quotient_claim(claim, snapshot, labels, nodes, parents, found.tables, policy)
                    admissible = not problems
                    errors += problems
                except BudgetExceeded as e:
                    stopped = e.stop; errors.append(str(e))      # admissible stays unknown
    except KeyError:
        return BundleVerification(False, admissible, coverage, (*errors, 'referenced node missing from bundle'))
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError) as e:
        return BundleVerification(False, admissible, coverage, (*errors, f'malformed bundle: {e}'))
    valid = structure and admissible is True and coverage is True
    if valid and challenges is not None and not challenges.consume(expect):
        valid = structure = False
        errors.append('context: challenge unknown or already used')
    return BundleVerification(structure, admissible, coverage, tuple(errors), policy.causal_contract,
        counts, unlisted, invalid,
        *((tuple(raw_nodes), snapshot, c) if valid else ((), None, None)),
        stopped)
