"""DAG -> quotient -> witness -> anchor -> secure transfer -> recovery.

Alice produces evidence and Bob verifies it. Both run in one process over the
in-memory transport. GAP comments mark places where the layers are not yet joined.
"""
from __future__ import annotations
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import *
from structa.anchoring import checkpoints as cp
from structa.anchoring.governance import (GovernancePolicy, GovernanceHistory,
    create_governance_genesis_trust, create_governance_history_anchor)
from structa.anchoring.keys import KeyRegistry, register_anchor_key
from structa.anchoring.witness_receipts import create_witness_receipt
from structa.evidence.gossip import GossipBatch, create_anchor_announcement, reconcile_gossip
from structa.evidence.recovery import (TrustedRecoveryCheckpoint,
    create_signed_recovery_snapshot, verify_and_restore_snapshot)
from structa.evidence.witness_state import WitnessStateStore
from structa.quotient.minimal_quotient import audit_minimal_quotient
from structa.witness.rewrite_witness import create_witness
from structa.witness.structural_invariants import TransformationSystem
from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph

def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def require(condition, message):
    if not condition: raise RuntimeError(message)

def observe(encoded):
    """Receiver's own reading of a node: here, the type of an atom."""
    require(encoded[0] == 1, 'expected an atom')
    size = int.from_bytes(encoded[3:7], 'big')
    return {'type': encoded[7:7 + size].decode('utf-8')}

def receiver_policy():
    return QuotientPolicy(observe, ('type',), policy_id='example.atom-type/1')

def build_graph(dag_dir, offset=0):
    """`offset` varies the payloads, giving a different graph state."""
    store = DagStore(dag_dir)
    store.put(Genesis.create(parameters={'run': 'example'}))
    nodes = [Atom.create('account', {'n': offset + 1}), Atom.create('account', {'n': offset + 2}),
             Atom.create('ledger', {'n': offset + 3})]
    for node in nodes: store.put(node)
    require(verify_store(dag_dir).ok, 'DAG verification failed')

    # Graph labels are node digests, which the evidence bundle checks.
    ids = tuple(n.digest.hex() for n in nodes)
    claim = QuotientClaim((('view', ((nodes[0].digest, nodes[1].digest), (nodes[2].digest,))),))
    report = audit_minimal_quotient(ids,
        {'view': {ids[0]: 'a', ids[1]: 'a', ids[2]: 'b'}}, {},
        {i: {'type': n.atom_type} for i, n in zip(ids, nodes)}, ['type'], [])
    require(report.feasible, 'quotient is not admissible')
    before = tuple((i,) for i in sorted(ids))
    classes = {}
    for element, label in report.classes.items(): classes.setdefault(label, []).append(element)
    after = tuple(sorted(tuple(sorted(c)) for c in classes.values()))

    system = TransformationSystem.merge_only()
    graph = WitnessBackedTransitionGraph(system)
    source, target = graph.add_vertex(before), graph.add_vertex(after)
    result = graph.add_transition(source, target, 1, 'merge', 'example',
                                  create_witness(before, after, system, 'same view', quotient_claim_digest(claim)))
    require(result.accepted and graph.audit().valid, 'witnessed transition rejected')
    return store, graph.export_snapshot(), graph.integrity_manifest(), claim

def witness_evidence(witnesses):
    governor = Ed25519PrivateKey.generate()
    registry = register_anchor_key(KeyRegistry(), public(governor), 1)
    policy = GovernancePolicy(1, 1, 1, (registry.records[0].key_id,))
    trust = create_governance_genesis_trust(policy, tuple(public(k) for k in witnesses.values()), 2)
    anchor = create_governance_history_anchor(GovernanceHistory((policy,), ()), registry, trust,
                                              list(witnesses.values()))
    # These receipts attest governance history; graph receipts below attest the root.
    receipts = tuple(create_witness_receipt(anchor, w, k) for w, k in witnesses.items())
    return GossipBatch(tuple(create_anchor_announcement(r, witnesses[r.witness_id]) for r in receipts), receipts)

def run(work: Path) -> dict:
    alice_key, bob_key, anchor_key = (Ed25519PrivateKey.generate() for _ in range(3))
    witnesses = {w: Ed25519PrivateKey.generate() for w in ('w1', 'w2')}
    witness_keys = {w: public(k) for w, k in witnesses.items()}

    # Alice: build, anchor and sign
    store, snapshot, manifest, claim = build_graph(work / 'dag')
    anchors = SQLiteAnchorStore(work / 'anchors.db')
    record = anchors.append('example-graph', manifest)
    # Bob challenges first; Alice signs for this policy, DAG, epoch and nonce only
    challenges = ChallengeStore(work / 'challenges.db')
    expect = challenges.issue('example-graph', 1)
    context = CheckpointContext(quotient_policy_hash(receiver_policy()), bundle_dag_root(store, snapshot),
                                expect.epoch, expect.nonce)
    signed = cp.sign_anchor_checkpoint(cp.create_anchor_checkpoint(record, context), anchor_key)
    batch = witness_evidence(witnesses)
    trusted_anchor = cp.AnchorTrustStore.from_public_keys([public(anchor_key)])
    graph_receipts = []
    for w, k in witnesses.items():
        witness = GraphWitness(work / f'{w}.db', w, k, trusted_anchor)
        graph_receipts.append(witness.witness(signed, anchors.history('example-graph')))
        witness.close()

    # Secure link
    ta, tb = InMemoryTransport.pair()
    stores = SPCPReplayStore(work / 'alice.db'), SPCPReplayStore(work / 'bob.db')
    initiator = LinkInitiator(ta, Initiator('alice', 'bob', alice_key, public(bob_key), stores[0]))
    responder = LinkResponder(tb, Responder('bob', bob_key, {'alice': public(alice_key)}, stores[1]))
    initiator.start(); responder.accept(); alice = initiator.finish(); bob = responder.finish()
    alice.send(MessageKind.SNAPSHOT,
        build_evidence_bundle(store, snapshot, manifest, signed, tuple(graph_receipts), claim))
    alice.send(MessageKind.GOSSIP, encode_gossip_batch(batch))

    # Bob: verify with keys he already trusts
    kind, payload = bob.receive()
    require(kind is MessageKind.SNAPSHOT, 'expected snapshot')
    checked = verify_evidence_bundle(payload, cp.AnchorTrustStore.from_public_keys([public(anchor_key)]),
        witness_keys, receiver_policy(), expect, minimum_witnesses=2, challenges=challenges)
    require(checked.valid, f'bad bundle: {checked.errors}')

    kind, payload = bob.receive()
    require(kind is MessageKind.GOSSIP, 'expected gossip')
    gossip = decode_gossip_batch(payload)
    report = reconcile_gossip(gossip, witness_keys, minimum_receipts=2)
    require(report.ok, f'bad gossip: {report.errors}')
    state = WitnessStateStore(work / 'witness.db')
    # record_receipt does not check signatures: only call it after reconcile_gossip.
    for receipt in gossip.receipts: state.record_receipt(receipt)

    # Recovery into an empty store
    backup = create_signed_recovery_snapshot(state, 'bob', 1, bob_key)
    restored = WitnessStateStore(work / 'restored.db')
    result = verify_and_restore_snapshot(backup, {'bob': public(bob_key)},
        TrustedRecoveryCheckpoint('bob', 1, backup.snapshot_commitment), restored, witness_keys)
    require(result.valid and result.receipts_verified, f'recovery failed: {result.reason}')
    require(restored.signed_receipts() == state.signed_receipts(), 'restored receipts differ')

    for closable in (alice, bob, *stores, state, restored, challenges):
        if hasattr(closable, 'close'): closable.close()
    return {'graph_root': checked.checkpoint.graph_root, 'receipts': len(gossip.receipts), 'restored': True}

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        print(run(Path(directory)))
