"""Large models: verdicts must stay right; the time bounds are deliberately loose."""
import time
import pytest
from structa import audit_minimal_quotient, audit_partial_operation, decide_minimal_quotient
from structa.quotient.relations import MAX_WITNESSES, reachability_violations

def model(n, tables=4):
    h = n // 2
    ops = {f'o{t}': {(a + i * h, (a + t) % h + j * h): (a + 1) % h + i * h
                     for a in range(h) for i in (0, 1) for j in (0, 1)} for t in range(tables)}
    return (tuple(range(n)), {'v': {x: x % h for x in range(n)}}, ops,
            {x: {'q': 0} for x in range(n)}, ['q'], set())

def test_large_model_is_decided_quickly():
    start = time.perf_counter()
    classes, feasible = decide_minimal_quotient(*model(5000))
    assert feasible and len(set(classes.values())) == 2500
    assert time.perf_counter() - start < 10

def test_large_violations_are_real_and_bounded():
    n = 2000
    xs, parts, ops, obs, q, edges = model(n)
    del ops['o0'][(1000, 0)]
    report = audit_minimal_quotient(xs, parts, ops, obs, q, edges)
    assert not report.feasible and 0 < len(report.definedness_violations) <= 2 * MAX_WITNESSES
    for _, a, b, a2, b2 in report.definedness_violations[:1]:
        assert (ops['o0'].get((a, b)) is None) != (ops['o0'].get((a2, b2)) is None)

def test_long_chain_reachability_needs_no_recursion():
    n = 5000; xs = tuple(range(n))
    classes = {x: x for x in xs}; classes[n - 1] = 0      # merge the two ends
    found = reachability_violations(xs, classes, {(i, i + 1) for i in range(n - 1)}, 'm')
    assert 0 < len(found) <= MAX_WITNESSES

def test_receiver_bounds_are_configurable():
    from structa import QuotientPolicy
    assert QuotientPolicy(lambda b: {}, (), max_carrier=10).max_carrier == 10
