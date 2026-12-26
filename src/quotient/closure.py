"""Incremental congruence closure: union-find with left and right use lists.

Facts are only ever added, so the classes only ever merge: after any further
calls to close(), the earlier equivalence is contained in the later one.
"""
from __future__ import annotations

from .budget import Meter


class CongruenceClosure:
    def __init__(self):
        self.parent, self._size = {}, {}
        self._left, self._right = {}, {}     # class root -> rows using it as that argument
        self._rows, self._signature = [], {}
        self._pending_rows, self._pending_pairs = [], []
        self.rows_hashed = 0

    def add(self, x) -> None:
        if x not in self.parent: self.parent[x] = x; self._size[x] = 1

    def find(self, x):
        parent = self.parent
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x

    def identify(self, a, b) -> None:
        self._pending_pairs.append((a, b))

    def add_row(self, table, a, b, result) -> None:
        """a . b = result in `table`; undefined (None) rows carry no information."""
        if result is None: return
        row = len(self._rows); self._rows.append((table, a, b, result))
        self._left.setdefault(self.find(a), []).append(row)
        self._right.setdefault(self.find(b), []).append(row)
        self._pending_rows.append(row)

    def _hash(self, row, meter):
        meter.charge('closure: hash row')
        self.rows_hashed += 1
        table, a, b, result = self._rows[row]
        other = self._signature.setdefault((table, self.find(a), self.find(b)), result)
        if self.find(other) != self.find(result): self._pending_pairs.append((other, result))

    def close(self, meter: Meter | None = None) -> None:
        """Process everything added since the last call."""
        meter = meter or Meter()
        while self._pending_rows or self._pending_pairs:
            if self._pending_rows:
                self._hash(self._pending_rows.pop(), meter)
                continue
            meter.charge('closure: merge')
            a, b = self._pending_pairs.pop()
            a, b = self.find(a), self.find(b)
            if a == b: continue
            if self._size[a] < self._size[b]: a, b = b, a
            self.parent[b] = a; self._size[a] += self._size[b]
            # only rows that mention the smaller class need rehashing
            moved_left, moved_right = self._left.pop(b, []), self._right.pop(b, [])
            self._left.setdefault(a, []).extend(moved_left)
            self._right.setdefault(a, []).extend(moved_right)
            for row in moved_left: self._hash(row, meter)
            for row in moved_right: self._hash(row, meter)

    def classes(self, xs) -> dict:
        """Class labels numbered in the order of xs."""
        labels = {}
        return {x: labels.setdefault(self.find(x), len(labels)) for x in xs}
