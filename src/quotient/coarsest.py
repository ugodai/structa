"""theta*: the coarsest strictly admissible equivalence, by partition refinement.

It is the greatest strong congruence inside (query kernel) and (causal twins).
It contains the forced closure theta exactly when theta is admissible; only then
is it the upper end of the interval of admissible quotients. There is no such
greatest element under the existential contract.
"""
from __future__ import annotations

from ..dag.encoding import enc
from .budget import Meter


def coarsest_strict_partition(xs, operation_tables, observations, query_fields, causal_edges,
                              meter: Meter | None = None) -> dict:
    meter = meter or Meter()
    xs = tuple(xs); q = tuple(query_fields)
    successors, predecessors = {x: set() for x in xs}, {x: set() for x in xs}
    for a, b in causal_edges:
        meter.charge('coarsest: edges')
        successors[a].add(b); predecessors[b].add(a)
    uses, dependents = {x: [] for x in xs}, {x: set() for x in xs}
    for name, table in operation_tables.items():
        for (a, b), r in table.items():
            meter.charge('coarsest: rows')
            if r is None: continue
            uses[a].append((name, 0, b, r)); uses[b].append((name, 1, a, r))
            dependents[r].update((a, b))
    block, members, initial = {}, [], {}
    for x in xs:
        meter.charge('coarsest: initial partition')
        key = (tuple(enc(observations[x][f]) for f in q), frozenset(successors[x]), frozenset(predecessors[x]))
        block[x] = initial.setdefault(key, len(initial))
        if block[x] == len(members): members.append(set())
        members[block[x]].add(x)

    def signature(x):
        meter.charge('coarsest: refine', 1 + len(uses[x]))
        return frozenset((name, side, other, block[r]) for name, side, other, r in uses[x])

    dirty = {}                                  # block -> elements whose signature may have changed
    for x in xs: dirty.setdefault(block[x], {})[x] = None
    while dirty:
        b, changed = dirty.popitem()
        clean = len(members[b]) - len(changed)
        groups, reference = {}, None
        if clean:
            # all clean members still share one signature
            reference = signature(next(x for x in members[b] if x not in changed))
            groups[reference] = []
        for x in changed: groups.setdefault(signature(x), []).append(x)
        if len(groups) == 1: continue
        def size(s, groups=groups, clean=clean, reference=reference):
            return len(groups[s]) + (clean if s == reference else 0)
        keep = max(groups, key=size)
        if clean and keep != reference:
            groups[reference] += [x for x in members[b] if x not in changed]
        moved = []
        for s, group in groups.items():
            if s == keep: continue
            new = len(members); members.append(set(group))
            for x in group: block[x] = new; members[b].discard(x)
            moved += group
        for x in moved:
            for d in dependents[x]: dirty.setdefault(block[d], {})[d] = None
    labels = {}
    return {x: labels.setdefault(block[x], len(labels)) for x in xs}
