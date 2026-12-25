"""Near-linear checks of an equivalence against operations and relations.

Verdicts are exact at every size. Violation lists are exhaustive for carriers up
to EXHAUSTIVE_CARRIER; above it they hold at most MAX_WITNESSES counterexamples,
one per failing group, because the full lists grow as the fourth power.
"""
from __future__ import annotations
from itertools import islice, product

EXHAUSTIVE_CARRIER = 64
MAX_WITNESSES = 100

def groups(xs, classes) -> dict:
    out = {}
    for x in xs: out.setdefault(classes[x], []).append(x)
    return out

def merged_pairs(xs, classes) -> tuple:
    """All (a, b), a before b in carrier order, that share a class."""
    members, seen, out = groups(xs, classes), {}, []
    for a in xs:
        k = classes[a]; seen[k] = seen.get(k, 0) + 1
        out.extend((a, b) for b in members[k][seen[k]:])
    return tuple(out)

def operation_violations(xs, classes, table):
    """(definedness, result) quadruples (a, b, a2, b2)."""
    members = groups(xs, classes)
    rows = {}
    for (a, b), r in table.items():
        if r is not None: rows.setdefault((classes[a], classes[b]), []).append((a, b, r))
    bad = []
    for (ca, cb), found in rows.items():
        partial = len(found) != len(members[ca]) * len(members[cb])
        split = len({classes[r] for _, _, r in found}) > 1
        if partial or split: bad.append((ca, cb, found, partial, split))
    if not bad: return (), ()
    defined, results = [], []
    if len(xs) <= EXHAUSTIVE_CARRIER:
        for a, a2 in product(xs, xs):
            if classes[a] != classes[a2]: continue
            for b, b2 in product(xs, xs):
                if classes[b] != classes[b2]: continue
                r, r2 = table.get((a, b)), table.get((a2, b2))
                if (r is None) != (r2 is None): defined.append((a, b, a2, b2))
                elif r is not None and classes[r] != classes[r2]: results.append((a, b, a2, b2))
        return tuple(defined), tuple(results)
    for ca, cb, found, partial, split in bad:
        a, b, r = found[0]
        if partial and len(defined) < MAX_WITNESSES:
            a2, b2 = next(p for p in product(members[ca], members[cb]) if table.get(p) is None)
            defined.append((a, b, a2, b2))
        if split and len(results) < MAX_WITNESSES:
            a2, b2, _ = next(row for row in found if classes[row[2]] != classes[r])
            results.append((a, b, a2, b2))
    return tuple(defined), tuple(results)

def edge_violations(xs, classes, edges, message) -> tuple:
    """Empty exactly when the relation is saturated."""
    members, count = groups(xs, classes), {}
    for a, b in edges:
        count.setdefault((classes[a], classes[b]), []).append((a, b))
    bad = [(k, v) for k, v in count.items() if len(v) != len(members[k[0]]) * len(members[k[1]])]
    if not bad: return ()
    if len(xs) <= EXHAUSTIVE_CARRIER:
        return tuple((a, b, a2, b2, message)
                     for a, a2 in product(xs, xs) if classes[a] == classes[a2]
                     for b, b2 in product(xs, xs) if classes[b] == classes[b2] and ((a, b) in edges) != ((a2, b2) in edges))
    out = []
    for (ca, cb), found in islice(bad, MAX_WITNESSES):
        a2, b2 = next(p for p in product(members[ca], members[cb]) if p not in edges)
        out.append((*found[0], a2, b2, message))
    return tuple(out)

def _components(xs, successors):
    """Strongly connected components, successors first (iterative Tarjan)."""
    index, low, stack, on_stack, out = {}, {}, [], set(), []
    for root in xs:
        if root in index: continue
        work = [(root, iter(successors.get(root, ())))]
        index[root] = low[root] = len(index); stack.append(root); on_stack.add(root)
        while work:
            node, rest = work[-1]
            for nxt in rest:
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index); stack.append(nxt); on_stack.add(nxt)
                    work.append((nxt, iter(successors.get(nxt, ())))); break
                if nxt in on_stack: low[node] = min(low[node], index[nxt])
            else:
                work.pop()
                if work: low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    component = []
                    while True:
                        x = stack.pop(); on_stack.discard(x); component.append(x)
                        if x == node: break
                    out.append(component)
    return out

def _successors(edges):
    out = {}
    for a, b in edges: out.setdefault(a, []).append(b)
    return out

def is_acyclic(xs, edges) -> bool:
    """No directed cycle, self-loops included."""
    return all(a != b for a, b in edges) and all(len(c) == 1 for c in _components(xs, _successors(edges)))

def reachability_violations(xs, classes, edges, message) -> tuple:
    """Saturation of the transitive closure, using one bit mask per element."""
    xs = tuple(xs)
    members = groups(xs, classes)
    wide = [m for m in members.values() if len(m) > 1]
    # nothing merged, or saturated edges (which implies saturated paths)
    if not wide or not edge_violations(xs, classes, edges, message): return ()
    position = {x: i for i, x in enumerate(xs)}
    successors, reach = _successors(edges), {}
    for component in _components(xs, successors):
        inside = set(component); mask = 0
        for x in component:
            for y in successors.get(x, ()):
                mask |= 1 << position[y]
                if y not in inside: mask |= reach[y]
        for x in component: reach[x] = mask
    class_masks = [sum(1 << position[x] for x in m) for m in wide]
    failures = []
    for m in wide:
        other = next((x for x in m if reach[x] != reach[m[0]]), None)
        if other is not None:
            diff = reach[m[0]] ^ reach[other]
            b = xs[(diff & -diff).bit_length() - 1]
            failures.append((m[0], b, other, b, message))
    checked = set()
    for x in xs:
        mask = reach[x]
        if mask in checked: continue
        checked.add(mask)
        for cm in class_masks:
            part = mask & cm
            if part and part != cm:
                rest = cm ^ part
                failures.append((x, xs[(part & -part).bit_length() - 1], x, xs[(rest & -rest).bit_length() - 1], message))
                break
        if len(failures) >= MAX_WITNESSES: break
    if not failures: return ()
    if len(xs) <= EXHAUSTIVE_CARRIER:
        def has(a, b): return reach[a] >> position[b] & 1
        return tuple((a, b, a2, b2, message)
                     for a, a2 in product(xs, xs) if classes[a] == classes[a2]
                     for b, b2 in product(xs, xs) if classes[b] == classes[b2] and has(a, b) != has(a2, b2))
    return tuple(failures[:MAX_WITNESSES])

def congruence_closure(xs, seeds, tables) -> dict:
    """Least equivalence containing the seed pairs and closed under results.
    Worklist congruence closure: each table row is rehashed only when the
    smaller of two merged classes contains one of its arguments."""
    parent = {x: x for x in xs}; size = dict.fromkeys(xs, 1)
    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x
    rows = [(i, a, b, r) for i, table in enumerate(tables) for (a, b), r in table.items() if r is not None]
    uses, signature, pending = {}, {}, list(seeds)
    def insert(row):
        i, a, b, r = rows[row]
        other = signature.setdefault((i, find(a), find(b)), r)
        if find(other) != find(r): pending.append((other, r))
    for row, (_, a, b, _) in enumerate(rows):
        uses.setdefault(a, []).append(row)
        if b != a: uses.setdefault(b, []).append(row)
        insert(row)
    while pending:
        a, b = pending.pop()
        a, b = find(a), find(b)
        if a == b: continue
        if size[a] < size[b]: a, b = b, a
        parent[b] = a; size[a] += size[b]
        moved = uses.pop(b, [])
        uses.setdefault(a, []).extend(moved)
        for row in moved: insert(row)
    labels, classes = {}, {}
    for x in xs: classes[x] = labels.setdefault(find(x), len(labels))
    return classes
