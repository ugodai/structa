"""Reproducible sparse-graph benchmark for incremental reachability."""
from __future__ import annotations
import argparse, json, platform, random, time, tracemalloc
from structa import IncrementalReachability

def run(n, seed=2162026):
    rng=random.Random(seed+n)
    nodes=tuple(range(n)); g=IncrementalReachability(nodes)
    # Sparse DAG with bounded out-degree; benchmark is explicit about this workload.
    edges=set()
    for i in range(n):
        for _ in range(2):
            if i+1<n:
                block_end=min(n, ((i//64)+1)*64)
                j=rng.randrange(i+1,block_end) if i+1<block_end else None
                if j is None: continue
                edges.add((i,j))
    ordered=sorted(edges)
    tracemalloc.start(); t0=time.perf_counter()
    stats=g.add_edges(ordered)
    elapsed=time.perf_counter()-t0
    _,peak=tracemalloc.get_traced_memory(); tracemalloc.stop()
    return {'nodes':n,'input_edges':len(ordered),'inserted_edges':stats.inserted_edges,
            'changed_rows':stats.changed_rows,'set_union_ops':stats.set_union_ops,
            'seconds':round(elapsed,6),'peak_bytes':peak,'reachable_pairs':sum(len(x) for x in g._desc)}

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--sizes',default='1000,10000,100000')
    args=ap.parse_args()
    print(json.dumps({'python':platform.python_version(),'platform':platform.platform(),
                      'workload':'independent 64-node DAG blocks, up to 2 outgoing candidate edges/node',
                      'results':[run(int(x)) for x in args.sizes.split(',')]},indent=2))
