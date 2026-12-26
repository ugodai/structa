"""Audit a finite model given as plain data: theta, optionally theta*, and
optionally a proposed partition compared with both."""
from __future__ import annotations

from .budget import BUDGET_EXCEEDED, Budget, BudgetExceeded, Meter
from .coarsest import coarsest_strict_partition
from .minimal_quotient import CausalContract, decide_minimal_quotient
from .partition import validate_partition

ADMISSIBLE, INADMISSIBLE = 'ADMISSIBLE', 'INADMISSIBLE'

def _blocks(xs, classes):
    out = {}
    for x in xs: out.setdefault(classes[x], []).append(x)
    return list(out.values())

def _spanning(blocks, classes):
    """Blocks that join more than one class of `classes`."""
    return [b for b in blocks if len({classes[x] for x in b}) > 1]

def _load(model):
    xs = model['carrier']
    if len(set(xs)) != len(xs): raise ValueError('duplicate carrier element')
    known = set(xs)
    def member(x):
        if x not in known: raise ValueError(f'element outside carrier: {x!r}')
        return x
    partitions = {}
    for name, blocks in model.get('partitions', {}).items():
        validate_partition(blocks)
        partitions[name] = {member(x): i for i, block in enumerate(blocks) for x in block}
    tables = {}
    for name, rows in model.get('tables', {}).items():
        table = tables[name] = {}
        for a, b, r in rows:
            if (member(a), member(b)) in table: raise ValueError(f'repeated row in table {name!r}')
            table[a, b] = None if r is None else member(r)
    q = tuple(model.get('query_fields', ()))
    observations = {x: model.get('observations', {}).get(x, {}) for x in xs}
    missing = [x for x in xs if any(f not in observations[x] for f in q)]
    if missing: raise ValueError(f'missing query field for {missing[0]!r}')
    edges = {(member(a), member(b)) for a, b in model.get('edges', ())}
    return tuple(xs), partitions, tables, observations, q, edges

def check_model(model: dict, contract: str = 'strict', compute_coarsest: bool = False,
                budget: Budget | None = None) -> dict:
    """Return a JSON-ready report. `status` is ADMISSIBLE, INADMISSIBLE or
    BUDGET_EXCEEDED; an INADMISSIBLE theta means no quotient of this model is."""
    contract = CausalContract(contract)
    if compute_coarsest and contract is not CausalContract.STRICT:
        raise ValueError('a coarsest quotient exists only under the strict contract')
    xs, partitions, tables, obs, q, edges = _load(model)
    candidate = model.get('candidate')
    meter = Meter(budget or Budget())
    report = {'contract': contract.value}
    try:
        classes, feasible = decide_minimal_quotient(xs, partitions, tables, obs, q, edges, contract, meter)
        report['status'] = ADMISSIBLE if feasible else INADMISSIBLE
        report['forced'] = _blocks(xs, classes)
        if compute_coarsest and feasible:
            top = coarsest_strict_partition(xs, tables, obs, q, edges, meter)
            report['coarsest'] = _blocks(xs, top)
        if candidate is not None:
            validate_partition(candidate)
            if {x for block in candidate for x in block} != set(xs):
                raise ValueError('candidate must cover the carrier exactly')
            own = {x: i for i, block in enumerate(candidate) for x in block}
            seeds = dict(partitions); seeds['candidate'] = own
            closed, ok = decide_minimal_quotient(xs, seeds, tables, obs, q, edges, contract,
                                                 meter)
            # admissible exactly when closing the candidate adds nothing and is admissible
            exact = not _spanning(_blocks(xs, closed), own)
            found = {'admissible': ok and exact,
                     'splits_forced': _spanning(_blocks(xs, classes), own),
                     'beyond_forced': _spanning(candidate, classes)}
            if 'coarsest' in report: found['beyond_coarsest'] = _spanning(candidate, top)
            report['candidate'] = found
    except BudgetExceeded as e:
        report['status'] = BUDGET_EXCEEDED
        report['stopped_at'] = e.stop.to_dict()
    report['steps'] = meter.steps
    return report
