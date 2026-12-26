"""Explicit work limits. Running out is its own outcome, never a verdict."""
from __future__ import annotations

from dataclasses import asdict, dataclass

BUDGET_EXCEEDED = 'BUDGET_EXCEEDED'

@dataclass(frozen=True, slots=True)
class Budget:
    """max_steps counts seed pairs, table rows hashed or checked, class merges,
    edges visited, elements observed and signature entries refined. None = unlimited."""
    max_nodes: int | None = 20_000
    max_tables: int | None = 64
    max_steps: int | None = 5_000_000

@dataclass(frozen=True, slots=True)
class StopPoint:
    limit: str      # max_nodes, max_tables or max_steps
    phase: str      # where the run stopped
    used: int       # steps done, or the size found for a size limit
    needed: int     # what the refused work would have brought it to
    allowed: int
    def to_dict(self) -> dict: return asdict(self)

class BudgetExceeded(Exception):
    def __init__(self, stop: StopPoint):
        super().__init__(f'{BUDGET_EXCEEDED}: {stop.limit}={stop.allowed} in {stop.phase} (needed {stop.needed})')
        self.stop = stop

class Meter:
    """One run against a budget. Not reusable across runs."""
    def __init__(self, budget: Budget | None = None):
        self.budget = budget or Budget(None, None, None); self.steps = 0

    def size(self, nodes: int, tables: int) -> None:
        for limit, found in (('max_nodes', nodes), ('max_tables', tables)):
            allowed = getattr(self.budget, limit)
            if allowed is not None and found > allowed:
                raise BudgetExceeded(StopPoint(limit, 'input', found, found, allowed))

    def charge(self, phase: str, n: int = 1) -> None:
        allowed = self.budget.max_steps
        if allowed is not None and self.steps + n > allowed:
            raise BudgetExceeded(StopPoint('max_steps', phase, self.steps, self.steps + n, allowed))
        self.steps += n
