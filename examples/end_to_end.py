"""DAG -> quotient -> witness -> anchor -> secure transfer -> recovery.

Alice produces evidence and Bob verifies it. Both run in one process over the
in-memory transport. GAP comments mark places where the layers are not yet joined.
"""
from __future__ import annotations
import struct, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import *
from structa.anchoring import checkpoints as cp
from structa.anchoring.governance import (GovernancePolicy, GovernanceHistory,
    create_governance_genesis_trust, create_governance_history_anchor)
from structa.anchoring.graph_receipts import (verify_graph_receipts,
    encode_graph_receipt, decode_graph_receipt)
from structa.anchoring.keys import KeyRegistry, register_anchor_key
from structa.anchoring.witness_receipts import create_witness_receipt
from structa.evidence.gossip import GossipBatch, create_anchor_announcement, reconcile_gossip
from structa.evidence.recovery import (TrustedRecoveryCheckpoint,
    create_signed_recovery_snapshot, verify_and_restore_snapshot)
from structa.evidence.witness_state import WitnessStateStore
from structa.quotient.minimal_quotient import audit_minimal_quotient
from structa.witness.graph_integrity import (encode_graph_snapshot, decode_graph_snapshot,
    encode_integrity_manifest, decode_integrity_manifest, verify_graph_snapshot)
from structa.witness.rewrite_witness import create_witness
from structa.witness.structural_invariants import TransformationSystem
from structa.witness.witness_backed_graph import WitnessBackedTransitionGraph

def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def require(condition, message):
    if not condition: raise RuntimeError(message)

def pack(*parts):
    return b''.join(struct.pack('!I', len(p)) + p for p in parts)

def unpack(data, count):
    parts, pos = [], 0
    for _ in range(count):
        (size,) = struct.unpack_from('!I', data, pos); pos += 4
        parts.append(data[pos:pos + size]); pos += size
    require(pos == len(data), 'bad envelope')
    return parts

def build_graph(dag_dir):
    store = DagStore(dag_dir)
    store.put(Genesis.create(parameters={'run': 'example'}))
    nodes = [Atom.create('account', {'n': 1}), Atom.create('account', {'n': 2}), Atom.create('ledger', {'n': 3})]
    for node in nodes: store.put(node)
    require(verify_store(dag_dir).ok, 'DAG verification failed')

    # GAP: node digests used as element labels are the only DAG-to-graph link.
    ids = tuple(n.digest.hex() for n in nodes)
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
                                  create_witness(before, after, system, 'same view'))
    require(result.accepted and graph.audit().valid, 'witnessed transition rejected')
    return graph.export_snapshot(), graph.integrity_manifest()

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
    snapshot, manifest = build_graph(work / 'dag')
    anchors = SQLiteAnchorStore(work / 'anchors.db')
    record = anchors.append('example-graph', manifest)
    signed = cp.sign_anchor_checkpoint(cp.create_anchor_checkpoint(record), anchor_key)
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
    # GAP: there is no standard envelope for snapshot + manifest + checkpoint + receipts.
    alice.send(MessageKind.SNAPSHOT, pack(encode_graph_snapshot(snapshot),
        encode_integrity_manifest(manifest), cp.encode_signed_anchor_checkpoint(signed),
        pack(*map(encode_graph_receipt, graph_receipts))))
    alice.send(MessageKind.GOSSIP, encode_gossip_batch(batch))

    # Bob: verify with keys he already trusts
    kind, payload = bob.receive()
    require(kind is MessageKind.SNAPSHOT, 'expected snapshot')
    raw_snapshot, raw_manifest, raw_checkpoint, raw_receipts = unpack(payload, 4)
    got_manifest = decode_integrity_manifest(raw_manifest)
    require(verify_graph_snapshot(decode_graph_snapshot(raw_snapshot), got_manifest).valid, 'bad snapshot')
    got = cp.decode_signed_anchor_checkpoint(raw_checkpoint)
    require(cp.verify_signed_anchor_checkpoint(got, cp.AnchorTrustStore.from_public_keys([public(anchor_key)])),
            'untrusted checkpoint')
    require((got.checkpoint.graph_root, got.checkpoint.snapshot_hash) ==
            (got_manifest.graph_root, got_manifest.snapshot_hash), 'checkpoint is for another graph')
    attested = verify_graph_receipts(got.checkpoint,
        tuple(map(decode_graph_receipt, unpack(raw_receipts, len(witness_keys)))), witness_keys, minimum_witnesses=2)
    require(attested.valid, f'graph root not witnessed: {attested.errors}')

    kind, payload = bob.receive()
    require(kind is MessageKind.GOSSIP, 'expected gossip')
    gossip = decode_gossip_batch(payload)
    report = reconcile_gossip(gossip, witness_keys, minimum_receipts=2)
    require(report.ok, f'bad gossip: {report.errors}')
    state = WitnessStateStore(work / 'witness.db')
    # record_receipt does not check signatures: only call it after reconcile_gossip.
    for receipt in gossip.receipts: state.record_receipt(receipt)

    # Recovery into an empty store
    # GAP: stored state keeps receipt summaries, not the signed receipts.
    backup = create_signed_recovery_snapshot(state, 'bob', 1, bob_key)
    restored = WitnessStateStore(work / 'restored.db')
    result = verify_and_restore_snapshot(backup, {'bob': public(bob_key)},
        TrustedRecoveryCheckpoint('bob', 1, backup.snapshot_commitment), restored)
    require(result.valid and restored.receipts() == state.receipts(), 'recovery failed')

    for closable in (alice, bob, *stores, state, restored):
        if hasattr(closable, 'close'): closable.close()
    return {'graph_root': manifest.graph_root, 'receipts': len(gossip.receipts), 'restored': True}

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        print(run(Path(directory)))
