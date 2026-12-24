import random
import pytest
from structa import IncrementalReachability
from structa.quotient.minimal_quotient import _reachability


def test_seeded_random_edge_insertions_match_full_transitive_closure():
    rng=random.Random(2162026)
    nodes=tuple(range(35)); g=IncrementalReachability(nodes); edges=set()
    for _ in range(12):
        batch=set()
        for _ in range(18):
            a,b=rng.sample(nodes,2); batch.add((a,b))
        edges |= batch; g.add_edges(batch)
        assert g.pairs()==_reachability(nodes,edges)


def test_predecessor_successor_rectangle_and_duplicate_edges():
    g=IncrementalReachability(('a','b','c','d','e'))
    g.add_edges((('a','b'),('b','c'),('d','e')))
    assert g.reachable('a','c') and not g.reachable('a','e')
    stats=g.add_edges((('c','d'),('a','b')))
    assert stats.inserted_edges==1
    assert g.reachable('a','e') and g.reachable('b','d')


def test_append_nodes_and_reject_invalid_edges():
    g=IncrementalReachability(('a',)); g.add_nodes(('b',))
    g.add_edges((('a','b'),)); assert g.reachable('a','b')
    with pytest.raises(ValueError): g.add_nodes(('a',))
    with pytest.raises(ValueError): g.add_edges((('a','missing'),))
