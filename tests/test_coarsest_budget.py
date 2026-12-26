import json, random
import pytest
from hypothesis import given, strategies as st
from structa import (Budget, BudgetExceeded, CongruenceClosure, Meter, check_model,
                     coarsest_strict_partition, decide_minimal_quotient)
from structa.cli import main
import reference as ref
from test_differential import SETTINGS, models, seeds

def kernel(cls):
    return {(a, b) for a in cls for b in cls if cls[a] == cls[b]}

@SETTINGS
@given(models(min_size=5, max_size=5))
def test_coarsest_is_the_greatest_admissible_of_all_equivalences(model):
    xs, partitions, tables, obs, edges = model
    top = coarsest_strict_partition(xs, tables, obs, ['q'], edges)
    admissible = [c for c in ref.equivalences(xs) if ref.admissible(xs, c, tables, obs, edges, 'strict')]
    # theta* ignores E0: it must contain every admissible equivalence and be one
    assert ref.admissible(xs, top, tables, obs, edges, 'strict')
    assert all(kernel(c) <= kernel(top) for c in admissible)
    theta, feasible = decide_minimal_quotient(xs, partitions, tables, obs, ['q'], edges)
    assert feasible == all(top[a] == top[b] for a, b in seeds(partitions))
    if feasible: assert kernel(theta) <= kernel(top)

def naive_coarsest(xs, tables, obs, edges):
    """Split by full signatures until stable."""
    near = {x: (obs[x]['q'], frozenset(b for a, b in edges if a == x),
                frozenset(a for a, b in edges if b == x)) for x in xs}
    cls = {x: list(near.values()).index(near[x]) for x in xs}
    while True:
        def signature(x):
            return (cls[x], frozenset((n, side, k[1 - side], cls[r]) for n, t in tables.items()
                                      for k, r in t.items() if r is not None
                                      for side in (0, 1) if k[side] == x))
        found = {x: signature(x) for x in xs}
        order = list(found.values())
        refined = {x: order.index(found[x]) for x in xs}
        if kernel(refined) == kernel(cls): return cls
        cls = refined

@SETTINGS
@given(models(min_size=6, max_size=14))
def test_refinement_equals_naive_refinement(model):
    xs, _, tables, obs, edges = model
    assert kernel(coarsest_strict_partition(xs, tables, obs, ['q'], edges)) == kernel(naive_coarsest(xs, tables, obs, edges))

@st.composite
def total_unary(draw, max_size):
    """Operations defined for every element, so blocks can only be told apart by
    where results land: splits then propagate over several rounds."""
    xs = tuple(range(draw(st.integers(2, max_size))))
    x = st.sampled_from(xs)
    unit = xs[0]
    tables = {f'f{i}': {(a, unit): draw(x) for a in xs} for i in range(draw(st.integers(1, 2)))}
    marked = draw(x)
    return xs, tables, {a: {'q': int(a == marked)} for a in xs}

@SETTINGS
@given(total_unary(12))
def test_refinement_with_total_operations_equals_naive(model):
    xs, tables, obs = model
    top = coarsest_strict_partition(xs, tables, obs, ['q'], set())
    assert kernel(top) == kernel(naive_coarsest(xs, tables, obs, set()))

@SETTINGS
@given(total_unary(5))
def test_coarsest_with_total_operations_is_greatest(model):
    xs, tables, obs = model
    top = coarsest_strict_partition(xs, tables, obs, ['q'], set())
    admissible = [c for c in ref.equivalences(xs) if ref.admissible(xs, c, tables, obs, set(), 'strict')]
    assert ref.admissible(xs, top, tables, obs, set(), 'strict')
    assert all(kernel(c) <= kernel(top) for c in admissible)

def test_refinement_on_long_dependency_chain():
    n = 3000; xs = tuple(range(n))
    table = {(i, 0): min(i + 1, n - 1) for i in range(n)}    # each split forces the next
    obs = {x: {'q': int(x == n - 1)} for x in xs}
    top = coarsest_strict_partition(xs, {'s': table}, obs, ['q'], set(), Meter(Budget(max_steps=500_000)))
    assert len(set(top.values())) == n

@SETTINGS
@given(models(max_size=10), st.data())
def test_closure_only_grows_across_revisions(model, data):
    xs, partitions, tables, _, _ = model
    facts = [('pair', s) for s in seeds(partitions)]
    facts += [('row', (n, a, b, r)) for n, t in tables.items() for (a, b), r in t.items()]
    facts = data.draw(st.permutations(facts))
    engine = CongruenceClosure()
    for x in xs: engine.add(x)
    before = kernel(engine.classes(xs))
    for kind, fact in facts:
        engine.identify(*fact) if kind == 'pair' else engine.add_row(*fact)
        engine.close()
        after = kernel(engine.classes(xs))
        assert before <= after
        before = after
    assert engine.classes(xs) == ref.closure(xs, partitions, tables)

MODEL = {'carrier': ['a', 'b', 'c', 'd'], 'partitions': {'p': [['a', 'b']]},
         'observations': {x: {'k': 1} for x in 'abcd'}, 'query_fields': ['k'], 'edges': []}

def test_report_compares_candidate_with_both_ends():
    model = dict(MODEL, candidate=[['a', 'b', 'c'], ['d']])
    report = check_model(model, compute_coarsest=True)
    assert report['status'] == 'ADMISSIBLE' and report['coarsest'] == [['a', 'b', 'c', 'd']]
    assert report['candidate'] == {'admissible': True, 'splits_forced': [],
                                   'beyond_forced': [['a', 'b', 'c']], 'beyond_coarsest': []}
    split = check_model(dict(MODEL, candidate=[['a'], ['b'], ['c'], ['d']]))
    assert not split['candidate']['admissible'] and split['candidate']['splits_forced'] == [['a', 'b']]

def test_budget_is_reported_with_a_reproducible_stop_point():
    full = check_model(MODEL, compute_coarsest=True)
    assert check_model(MODEL, compute_coarsest=True, budget=Budget(max_steps=full['steps'])) == full
    short = check_model(MODEL, compute_coarsest=True, budget=Budget(max_steps=full['steps'] - 1))
    assert short['status'] == 'BUDGET_EXCEEDED' and short['stopped_at']['limit'] == 'max_steps'
    assert short == check_model(MODEL, compute_coarsest=True, budget=Budget(max_steps=full['steps'] - 1))
    nodes = check_model(MODEL, budget=Budget(max_nodes=3))
    assert nodes['stopped_at'] == {'limit': 'max_nodes', 'phase': 'input', 'used': 4, 'needed': 4, 'allowed': 3}

@pytest.mark.parametrize('extra,args,code', [
    ({}, ['--compute-coarsest'], 0),
    ({'candidate': [['a'], ['b'], ['c'], ['d']]}, [], 1),
    ({'observations': {x: {'k': x} for x in 'abcd'}}, [], 1),
    ({}, ['--max-steps', '1'], 3),
    ({}, ['--contract', 'existential', '--compute-coarsest'], 2),
    ({'edges': [['a', 'zz']]}, [], 2)])
def test_cli_exit_codes(tmp_path, capsys, extra, args, code):
    path = tmp_path / 'm.json'; path.write_text(json.dumps(dict(MODEL, **extra)))
    assert main(['check', str(path), *args]) == code
