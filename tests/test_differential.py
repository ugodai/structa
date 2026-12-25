"""Differential and property-based checks of the closure and the admissibility verdict.

Three implementations must agree: the naive fixed point in reference.py, the
worklist union-find, and IncrementalMGQ fed the same model in revisions. Tables
are partial, and graphs may contain cycles and self-loops.

STRUCTA_EXAMPLES=20000 pytest tests/test_differential.py   # deeper run
"""
import os
from hypothesis import given, settings, strategies as st
from structa import IncrementalMGQ, audit_minimal_quotient, decide_minimal_quotient
from structa.quotient.relations import congruence_closure
import reference as ref

SETTINGS = settings(max_examples=int(os.environ.get('STRUCTA_EXAMPLES', 150)),
                    deadline=None, derandomize=not os.environ.get('STRUCTA_EXAMPLES'))
CONTRACTS = st.sampled_from(['strict', 'existential'])

@st.composite
def models(draw, min_size=1, max_size=9):
    xs = tuple(range(draw(st.integers(min_size, max_size))))
    x = st.sampled_from(xs)
    partitions = draw(st.dictionaries(st.sampled_from('pq'),
                                      st.dictionaries(x, st.integers(0, 2), max_size=4)))
    tables = draw(st.dictionaries(st.sampled_from('fg'),
                                  st.dictionaries(st.tuples(x, x), st.none() | x, max_size=14)))
    # observations are mostly equal, so that admissible cases are common
    obs = {i: {'q': draw(st.sampled_from([0, 0, 0, 1]))} for i in xs}
    edges = draw(st.sets(st.tuples(x, x), max_size=8))
    return xs, partitions, tables, obs, edges

def seeds(partitions):
    out = []
    for part in partitions.values():
        first = {}
        out += [(first.setdefault(label, x), x) for x, label in part.items()]
    return out

@SETTINGS
@given(models(max_size=12))
def test_worklist_union_find_equals_naive_fixed_point(model):
    xs, partitions, tables, _, _ = model
    assert congruence_closure(xs, seeds(partitions), tuple(tables.values())) == ref.closure(xs, partitions, tables)

@SETTINGS
@given(models(), CONTRACTS)
def test_verdict_equals_definitions(model, contract):
    xs, partitions, tables, obs, edges = model
    cls = ref.closure(xs, partitions, tables)
    expected = ref.admissible(xs, cls, tables, obs, edges, contract)
    report = audit_minimal_quotient(xs, partitions, tables, obs, ['q'], edges, contract)
    assert (report.classes, report.feasible) == (cls, expected)
    assert decide_minimal_quotient(xs, partitions, tables, obs, ['q'], edges, contract) == (cls, expected)
    assert report.direct_causality_preserved == ref.saturated(xs, cls, edges)
    assert report.causal_reachability_preserved == ref.saturated(xs, cls, ref.paths(edges))

@SETTINGS
@given(models(min_size=5, max_size=5), CONTRACTS)
def test_exhaustive_five_elements(model, contract):
    """All 52 equivalences: an admissible one exists iff the closure is, and it is finest."""
    xs, partitions, tables, obs, edges = model
    candidates = [c for c in ref.equivalences(xs)
                  if all(c[a] == c[b] for a, b in seeds(partitions))
                  and ref.admissible(xs, c, tables, obs, edges, contract)]
    classes, feasible = decide_minimal_quotient(xs, partitions, tables, obs, ['q'], edges, contract)
    assert feasible == bool(candidates)
    if feasible:
        assert classes in candidates
        assert all(c[a] == c[b] for c in candidates for a in xs for b in xs if classes[a] == classes[b])

@SETTINGS
@given(models(), st.data())
def test_incremental_union_find_equals_naive_on_every_revision(model, data):
    xs, partitions, tables, obs, edges = model
    revisions = data.draw(st.integers(1, 4))
    when = st.integers(0, revisions - 1)
    # nodes arrive in order; a fact may arrive once all its elements exist
    born = sorted(data.draw(st.lists(when, min_size=len(xs), max_size=len(xs))))
    born[0] = 0
    def later(*items):
        first = max(born[i] for i in items if i is not None)
        return data.draw(st.integers(first, revisions - 1))
    part_at = {(n, x): later(x) for n, p in partitions.items() for x in p}
    row_at = {(n, k): later(*k, r) for n, t in tables.items() for k, r in t.items()}
    edge_at = {e: later(*e) for e in sorted(edges)}
    engine = IncrementalMGQ()
    for now in range(revisions):
        new = tuple(x for x in xs if born[x] == now)
        parts = {n: {x: l for x, l in p.items() if part_at[n, x] == now} for n, p in partitions.items()}
        rows = {n: {k: r for k, r in t.items() if row_at[n, k] == now} for n, t in tables.items()}
        engine.apply(nodes=new, local_partitions=parts, operation_tables=rows,
                     observations={x: obs[x] for x in new}, query_fields=['q'],
                     causal_edges={e for e in edges if edge_at[e] == now})
        seen = tuple(x for x in xs if born[x] <= now)
        parts_so_far = {n: {x: l for x, l in p.items() if part_at[n, x] <= now} for n, p in partitions.items()}
        rows_so_far = {n: {k: r for k, r in t.items() if row_at[n, k] <= now} for n, t in tables.items()}
        edges_so_far = {e for e in edges if edge_at[e] <= now}
        cls = ref.closure(seen, parts_so_far, rows_so_far)
        # the incremental structure itself, not only the report from the batch audit
        pairs = {(engine._find(x), cls[x]) for x in seen}
        assert len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs})
        assert engine.report.classes == cls
        assert engine.report.feasible == ref.admissible(seen, cls, rows_so_far,
                                                        obs, edges_so_far, 'strict')

@SETTINGS
@given(st.integers(2, 6), st.data())
def test_late_merge_cascades_through_earlier_rows(length, data):
    """Two chains of partial rows exist first; one identification arrives later
    and must propagate link by link. Random models almost never produce this."""
    xs = tuple(range(2 * length))
    order = data.draw(st.permutations(xs))              # carrier order is arbitrary
    left, right = order[:length], order[length:]
    side = data.draw(st.sampled_from(['same', 'left', 'right']))
    def row(chain, i):
        a, r = chain[i], chain[i + 1]
        key = {'same': (a, a), 'left': (a, chain[0]), 'right': (chain[0], a)}[side]
        return key, r
    rows = dict(row(c, i) for c in (left, right) for i in range(length - 1))
    partitions = {'p': {left[0]: 0, right[0]: 0}}
    obs = {x: {'q': 0} for x in xs}
    split = data.draw(st.integers(0, len(rows)))
    keys = data.draw(st.permutations(sorted(rows)))
    batches = [keys[:split], keys[split:]]
    engine = IncrementalMGQ()
    engine.apply(nodes=xs, operation_tables={'f': {k: rows[k] for k in batches[0]}},
                 observations=obs, query_fields=['q'])
    engine.apply(operation_tables={'f': {k: rows[k] for k in batches[1]}})
    engine.apply(local_partitions=partitions)
    cls = ref.closure(xs, partitions, {'f': rows})
    assert all(cls[a] == cls[b] for a, b in zip(left, right))
    pairs = {(engine._find(x), cls[x]) for x in xs}
    assert len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs})
    assert congruence_closure(xs, seeds(partitions), (rows,)) == cls
