import runpy
from pathlib import Path
from dataclasses import replace
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from structa import *
from structa.evidence import bundle as B

E = EXAMPLE = runpy.run_path(str(Path(__file__).parents[1] / 'examples' / 'end_to_end.py'))
POLICY = E['receiver_policy']()
NONCE = bytes(range(32))
kind = lambda node: {'kind': node[0]}

def policy(*operations, contract='strict', observe=kind, fields=('kind',), policy_id='test/1'):
    return QuotientPolicy(observe, fields, operations, contract, policy_id=policy_id)

class Case:
    """A signed bundle and everything a receiver needs to check it."""
    def __init__(self, tmp_path, store, snapshot, manifest, claim, used=POLICY, witnesses=2, tag='x'):
        cp, pub = E['cp'], E['public']
        tmp_path.mkdir(exist_ok=True)
        self.anchor = Ed25519PrivateKey.generate()
        keys = {f'w{i}': Ed25519PrivateKey.generate() for i in range(1, witnesses + 1)}
        self.trust = cp.AnchorTrustStore.from_public_keys([pub(self.anchor)])
        self.keys = {w: pub(k) for w, k in keys.items()}
        self.policy, self.expect = used, BundleExpectation('g', 7, NONCE)
        record = SQLiteAnchorStore(tmp_path / f'{tag}.db').append('g', manifest)
        context = CheckpointContext(quotient_policy_hash(used), bundle_dag_root(store, snapshot), 7, NONCE)
        self.signed = cp.sign_anchor_checkpoint(cp.create_anchor_checkpoint(record, context), self.anchor)
        receipts = tuple(create_graph_receipt(self.signed, self.trust, w, k) for w, k in keys.items())
        self.parts = (store, snapshot, manifest, claim, receipts)
        self.data = build_evidence_bundle(store, snapshot, manifest, self.signed, receipts, claim)

    def check(self, data=None, used=None, expect=None, threshold=None, **kw):
        return verify_evidence_bundle(data or self.data, self.trust, self.keys, used or self.policy,
                                      expect or self.expect, threshold or len(self.keys), **kw)

@pytest.fixture
def case(tmp_path):
    return Case(tmp_path, *E['build_graph'](tmp_path / 'dag'))

def test_valid_bundle_sets_all_three_flags(case):
    r = case.check()
    assert (r.structure_valid, r.admissible, r.policy_coverage, r.valid) == (True, True, True, True)
    assert len(r.nodes) == 3 and r.causal_contract is CausalContract.STRICT and not r.errors

def test_every_byte_is_covered(case):
    for i in range(len(case.data)):
        bad = case.data[:i] + bytes((case.data[i] ^ 1,)) + case.data[i + 1:]
        r = case.check(bad)
        assert not r.valid and not r.nodes, i

@pytest.mark.parametrize('field,value', [('graph_id', 'other'), ('epoch', 8), ('nonce', bytes(32))])
def test_signed_evidence_cannot_move_to_another_context(case, field, value):
    r = case.check(expect=replace(case.expect, **{field: value}))
    assert not r.structure_valid and r.errors == (f'context: {field} mismatch',)
    assert r.admissible and r.policy_coverage          # reported independently

@pytest.mark.parametrize('change', [dict(policy_id='example.atom-type/2'), dict(query_fields=()),
                                    dict(causal_contract=CausalContract.EXISTENTIAL)])
def test_policy_is_bound_into_the_checkpoint(case, change):
    r = case.check(used=replace(case.policy, **change))
    assert not r.structure_valid and 'context: policy_hash mismatch' in r.errors

def test_challenge_is_single_use(case, tmp_path):
    store = ChallengeStore(tmp_path / 'c.db')
    assert not case.check(challenges=store).valid      # never issued
    store.db.execute('INSERT INTO challenges VALUES(?,?,?)', (NONCE, 'g', 7))
    assert case.check(challenges=store).valid
    again = case.check(challenges=store)
    assert not again.valid and 'already used' in again.errors[0] and not again.nodes
    store.close()

def test_failed_verification_keeps_the_challenge(case, tmp_path):
    store = ChallengeStore(tmp_path / 'c.db')
    store.db.execute('INSERT INTO challenges VALUES(?,?,?)', (NONCE, 'g', 7))
    assert not case.check(threshold=3, challenges=store).valid
    assert case.check(challenges=store).valid
    store.close()

def test_receipts_do_not_carry_over_to_another_context(case):
    """Same graph state, new nonce: the old witness receipts must not count."""
    cp = E['cp']
    c = case.signed.checkpoint
    fresh = replace(c.context, nonce=bytes(32))
    digest = cp._checkpoint_digest(c.graph_id, c.sequence, c.record_hash, c.graph_root, c.snapshot_hash, fresh)
    other = replace(c, context=fresh, checkpoint_hash=digest)
    result = verify_graph_receipts(other, case.parts[4], case.keys, 1)
    assert not result.valid and not result.conflicting_witnesses and result.rejected_witnesses == ('w1', 'w2')

@pytest.mark.parametrize('change,error', [
    (lambda nodes: nodes[1:], 'missing'),
    (lambda nodes: nodes + [Atom.create('extra', 1).encoded], None),
    (lambda nodes: nodes[::-1], 'nodes not unique and ordered'),
    (lambda nodes: nodes + nodes[:1], 'nodes not unique and ordered')])
def test_node_set_must_be_exact(case, change, error):
    *front, receipts, nodes = B._split(case.data)
    r = case.check(B._encode(*front, receipts, change(nodes)))
    assert not r.valid and (error is None or any(error in e for e in r.errors))

def test_trust_is_required(case):
    assert not case.check(threshold=3).structure_valid
    case.keys = {}
    assert not case.check(threshold=1).structure_valid
    case.trust = type(case.trust).from_public_keys([])
    assert 'untrusted checkpoint' in case.check(threshold=1).errors

def test_stricter_observation_rejects_merge_but_not_structure(tmp_path):
    strict = policy(observe=lambda node: {'bytes': node}, fields=('bytes',))
    r = Case(tmp_path, *E['build_graph'](tmp_path / 'dag'), used=strict).check()
    assert (r.structure_valid, r.admissible, r.policy_coverage) == (True, False, True)

@pytest.mark.parametrize('claim', [QuotientClaim(), None])
def test_claim_cannot_be_swapped_or_dropped(case, claim):
    snapshot, manifest, checkpoint, _, receipts, nodes = B._split(case.data)
    raw = b'' if claim is None else encode_quotient_claim(claim)
    r = case.check(B._encode(snapshot, manifest, checkpoint, raw, receipts, nodes))
    assert not r.structure_valid and r.admissible is not True

def rebound(tmp_path, **witness_args):
    """The example graph with its single witness rebuilt."""
    store, snapshot, manifest, claim = E['build_graph'](tmp_path / 'dag')
    system = E['TransformationSystem'].merge_only()
    graph = E['WitnessBackedTransitionGraph'](system)
    before, after = (v.partition for v in snapshot.vertices)
    s, t = graph.add_vertex(before), graph.add_vertex(after)
    witness = E['create_witness'](before, after, system, **{k: f(claim) for k, f in witness_args.items()})
    assert graph.add_transition(s, t, 1, 'merge', 'x', witness).accepted
    return store, graph.export_snapshot(), graph.integrity_manifest(), claim

@pytest.mark.parametrize('witness_args', [
    {},                                                                      # nothing
    {'rationale': lambda c: 'quotient:' + quotient_claim_digest(c).hex()},   # only free text
    {'claim_digest': lambda c: bytes(32)}])                                  # another claim
def test_claim_must_be_in_the_witness_chain(tmp_path, witness_args):
    r = Case(tmp_path, *rebound(tmp_path, **witness_args)).check()
    assert not r.structure_valid and r.admissible is True
    assert 'claim is not bound into the witnessed graph' in r.errors

def test_claim_encoding_is_canonical():
    a, b, c, d = (bytes((i,)) * 32 for i in range(4))
    one = QuotientClaim((('q', ((c, d),)), ('p', ((b, a), (c,))), ('empty', ())), (('f', ((b, b, a), (a, b, None), (a, a, b))),))
    two = QuotientClaim((('p', ((a, b),)), ('q', ((d, c, d),))), (('f', ((a, a, b), (b, b, a))),))
    data = encode_quotient_claim(one)
    assert data == encode_quotient_claim(two) and encode_quotient_claim(decode_quotient_claim(data)) == data
    for bad in (QuotientClaim((('p', ((a, b), (b, c))),)), QuotientClaim((('p', ()), ('p', ()))),
                QuotientClaim((), (('f', ((a, a, b), (a, a, c))),))):
        with pytest.raises(ValueError): encode_quotient_claim(bad)

def test_causality_comes_from_the_dag():
    from structa.evidence.quotient_claim import _causal_edges
    a, b, x, c = (bytes((i,)) * 32 for i in range(4))
    parents = {a: (), b: (a,), x: (b,), c: (x,)}
    assert _causal_edges({a, b, c}, parents) == {(a.hex(), b.hex()), (b.hex(), c.hex())}

def operation_case(tmp_path, blocks, used, nodes=None):
    """Default nodes: a, b, add(a,b), add(b,a); the graph merges the names in blocks."""
    tmp_path.mkdir(exist_ok=True)
    store = DagStore(tmp_path / 'ops')
    a, b = Atom.create('n', 1), Atom.create('n', 2)
    r1, r2 = (Operation.create('add', 1, (x.digest, y.digest)) for x, y in ((a, b), (b, a)))
    nodes = nodes or {'a': a, 'b': b, 'r1': r1, 'r2': r2}
    for n in nodes.values(): store.put(n)
    merged = [[nodes[k].digest for k in block] for block in blocks]
    claim = QuotientClaim((('view', tuple(map(tuple, merged))),))
    before = tuple(sorted((n.digest.hex(),) for n in nodes.values()))
    in_block = {d for block in merged for d in block}
    after = tuple(sorted([tuple(sorted(d.hex() for d in block)) for block in merged] +
                         [(n.digest.hex(),) for n in nodes.values() if n.digest not in in_block]))
    system = E['TransformationSystem'].merge_only()
    graph = E['WitnessBackedTransitionGraph'](system)
    s, t = graph.add_vertex(before), graph.add_vertex(after)
    witness = E['create_witness'](before, after, system, claim_digest=quotient_claim_digest(claim))
    assert graph.add_transition(s, t, 1, 'merge', 'x', witness).accepted
    return Case(tmp_path, store, graph.export_snapshot(), graph.integrity_manifest(), claim, used, 1)

def test_receiver_operations_reject_what_sender_omits(tmp_path):
    loose = operation_case(tmp_path / 'l', [('a', 'b')], policy()).check()
    assert loose.valid and loose.unlisted_operations == ('add',)
    r = operation_case(tmp_path / 's', [('a', 'b')], policy('add')).check()
    assert (r.structure_valid, r.admissible, r.policy_coverage) == (True, False, True)
    assert r.operation_counts == (('add', 2),)

def test_receiver_operations_accept_compatible_merge(tmp_path):
    assert operation_case(tmp_path, [('r1', 'r2')], policy('add')).check().valid

def test_required_operation_that_is_absent_is_not_covered(tmp_path):
    r = operation_case(tmp_path, [('r1', 'r2')], policy('add', 'mul')).check()
    assert (r.structure_valid, r.admissible, r.policy_coverage, r.valid) == (True, True, False, False)
    assert r.operation_counts == (('add', 2), ('mul', 0))

def test_operation_node_outside_graph_is_not_covered():
    from structa.evidence.quotient_claim import operation_coverage
    a = Atom.create('n', 1); r = Operation.create('add', 1, (a.digest, a.digest))
    found = operation_coverage({a.digest}, {r.digest: r.encoded}, {r.digest: r.parents}, ('add',))
    assert not found.covered and found.tables is None

def factor_case(contract):
    """a1, a2 equivalent inputs; each has its own result with the shared k."""
    from structa.quotient.minimal_quotient import audit_minimal_quotient
    xs = ('a1', 'a2', 'k', 'r1', 'r2')
    table = {('a1', 'k'): 'r1', ('a2', 'k'): 'r2'}
    return audit_minimal_quotient(xs, {'v': {'a1': 0, 'a2': 0}}, {'add': table}, {x: {} for x in xs}, [],
        [('a1', 'r1'), ('k', 'r1'), ('a2', 'r2'), ('k', 'r2')], contract)

def test_contracts_differ_on_factorised_results():
    strict, loose = factor_case('strict'), factor_case('existential')
    assert loose.classes == strict.classes and loose.classes['r1'] == loose.classes['r2']
    assert not strict.feasible and loose.feasible
    assert loose.causal_contract is CausalContract.EXISTENTIAL and not loose.direct_causality_preserved

@pytest.mark.parametrize('edges', [[('a', 'b')], [('a', 'x'), ('x', 'b')]])
def test_existential_rejects_cycles(edges):
    from structa.quotient.minimal_quotient import audit_minimal_quotient
    xs = ('a', 'x', 'b')
    report = audit_minimal_quotient(xs, {'v': {'a': 0, 'b': 0}}, {}, {x: {} for x in xs}, [], edges, 'existential')
    assert not report.feasible and not report.class_graph_acyclic

def test_bundle_accepts_factorisation_only_when_chosen(tmp_path):
    a1, a2, k = (Atom.create('n', i) for i in (1, 2, 3))
    r1, r2 = (Operation.create('add', 1, (x.digest, k.digest)) for x in (a1, a2))
    nodes = {'a1': a1, 'a2': a2, 'k': k, 'r1': r1, 'r2': r2}
    blocks = [('a1', 'a2'), ('r1', 'r2')]
    assert operation_case(tmp_path / 's', blocks, policy('add'), nodes).check().admissible is False
    r = operation_case(tmp_path / 'e', blocks, policy('add', contract='existential'), nodes).check()
    assert r.valid and r.causal_contract is CausalContract.EXISTENTIAL

def test_policy_needs_an_id_and_a_known_contract():
    with pytest.raises(ValueError): QuotientPolicy(kind, (), causal_contract='loose')
    with pytest.raises(ValueError): quotient_policy_hash(QuotientPolicy(kind, ()))

def test_bundle_survives_a_forged_receipt_copy(case):
    from structa.anchoring.graph_receipts import decode_graph_receipt, encode_graph_receipt
    *front, receipts, nodes = B._split(case.data)
    forged = encode_graph_receipt(replace(decode_graph_receipt(receipts[0]), signature=b'\0' * 64))
    ordered = sorted([*receipts, forged], key=lambda r: (decode_graph_receipt(r).witness_id, r))
    r = case.check(B._encode(*front, ordered, nodes))
    assert r.valid and r.invalid_receipts == 1

@pytest.mark.parametrize('limit', [dict(max_steps=3), dict(max_nodes=2), dict(max_tables=0)])
def test_budget_is_not_a_verdict_and_keeps_the_challenge(tmp_path, limit):
    used = replace(policy('add'), **limit)
    case = operation_case(tmp_path, [('r1', 'r2')], used)
    store = ChallengeStore(tmp_path / 'c.db')
    store.db.execute('INSERT INTO challenges VALUES(?,?,?)', (NONCE, 'g', 7))
    r = case.check(challenges=store)
    assert (r.status, r.structure_valid, r.admissible, r.valid) == ('BUDGET_EXCEEDED', True, None, False)
    assert r.budget.limit == next(iter(limit)) and not r.nodes
    assert case.check(used=policy('add'), challenges=store).status == 'VALID'
    store.close()
