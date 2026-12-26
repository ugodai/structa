"""What counts as a partition, and when two of them are the same one."""
from __future__ import annotations


class InvalidPartition(ValueError): pass

def validate_partition(partition) -> None:
    """Blocks must be non-empty and pairwise disjoint, with no repeated element.
    The empty partition (of an empty carrier) is valid."""
    seen = set()
    if not isinstance(partition, (tuple, list)): raise InvalidPartition('partition must be a sequence of blocks')
    for block in partition:
        if not isinstance(block, (tuple, list)): raise InvalidPartition('block must be a sequence of elements')
        if not block: raise InvalidPartition('empty block')
        for element in block:
            try:
                if element in seen: raise InvalidPartition('element occurs more than once')
                seen.add(element)
            except TypeError as e: raise InvalidPartition('element is not hashable') from e

def same_partition(a, b) -> bool:
    """Equality that ignores the order of blocks and of elements within them."""
    return {frozenset(x) for x in a} == {frozenset(x) for x in b}
