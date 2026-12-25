"""Deliberately naive definitions, sharing no code with structa. Slow and obvious."""

def closure(xs, partitions, tables):
    """Least fixed point by rescanning everything until nothing changes."""
    cls = {x: i for i, x in enumerate(xs)}
    def merge(a, b):
        keep, drop = sorted((cls[a], cls[b]))
        if keep == drop: return False
        for x in xs:
            if cls[x] == drop: cls[x] = keep
        return True
    for part in partitions.values():
        for a in part:
            for b in part:
                if part[a] == part[b]: merge(a, b)
    changed = True
    while changed:
        changed = False
        for table in tables.values():
            for (a, b), r in table.items():
                for (c, d), s in table.items():
                    if r is not None and s is not None and cls[a] == cls[c] and cls[b] == cls[d]:
                        changed |= merge(r, s)
    labels = {}
    return {x: labels.setdefault(cls[x], len(labels)) for x in xs}

def paths(edges):
    """Pairs joined by one or more edges."""
    reach = set(edges)
    while True:
        more = {(a, d) for a, b in reach for c, d in reach if b == c} - reach
        if not more: return reach
        reach |= more

def saturated(xs, cls, relation):
    return all(((a, b) in relation) == ((c, d) in relation)
               for a in xs for c in xs if cls[a] == cls[c]
               for b in xs for d in xs if cls[b] == cls[d])

def strong(xs, cls, tables):
    return all((t.get((a, b)) is None) == (t.get((c, d)) is None)
               and (t.get((a, b)) is None or cls[t[a, b]] == cls[t[c, d]])
               for t in tables.values()
               for a in xs for c in xs if cls[a] == cls[c]
               for b in xs for d in xs if cls[b] == cls[d])

def admissible(xs, cls, tables, obs, edges, contract):
    if not strong(xs, cls, tables): return False
    if any(cls[a] == cls[b] and obs[a] != obs[b] for a in xs for b in xs): return False
    if contract == 'strict':
        return saturated(xs, cls, set(edges)) and saturated(xs, cls, paths(edges))
    return not any(a == b for a, b in paths({(cls[a], cls[b]) for a, b in edges}))

def equivalences(xs):
    """Every equivalence on xs, as class labellings."""
    if not xs:
        yield {}
        return
    for rest in equivalences(xs[:-1]):
        for label in range(len(set(rest.values())) + 1):
            yield {**rest, xs[-1]: label}
