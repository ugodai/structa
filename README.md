# StructA

[![tests](https://github.com/ugodai/structa/actions/workflows/tests.yml/badge.svg)](https://github.com/ugodai/structa/actions/workflows/tests.yml)
  
**StructA** is (not merely) a tool for graph validation or finding equivalent nodes.     
It is a mechanism for **formal structural compatibility analysis** that can (not only) detect incompatibilities between a structure and a given set of rules, but also mathematically demonstrate why those incompatibilities cannot be resolved through additional merges.

> **Status:** research prototype. It has had no external security review. Do not use it to protect real data.     

Experimental Python reference implementation:     
- a content-addressed DAG
- quotient (equivalence) analysis on finite models
- signed evidence
- a secure peer channel    

Please check our **parent project**: [ugodai/quotient-gate](https://github.com/ugodai/quotient-gate)

See [how StructA relates to quotient-gate](docs/QUOTIENT-GATE.md).

![StructA-scheme](docs/StructA-scheme.png)

## Features

- **DAG storage.** Append-only, SHA-256 content-addressed nodes with a read-only integrity verifier.
- **Provenance.** External provenance archive, coverage audit and information-loss analysis.
- **Quotients.** Minimal global quotient (finite candidate), incremental updates, transition graphs, structural invariants and rewrite witnesses.
- **Anchoring and governance.** Signed checkpoints, key lifecycle, threshold authorization and policy history.
- **Witness network.** Gossip reconciliation, persistent state, recovery and replication.
- **SPCP v2.0.** Three-message authenticated handshake (X25519, Ed25519, HKDF-SHA256) with ChaCha20-Poly1305 frames.
- **Secure link.** Gossip batches over SPCP on a message transport (in-memory adapter only).
- **Evidence bundle.** DAG nodes, graph, checkpoint and witness receipts, bound to one policy and challenge ([protocol](docs/PROTOCOL.md)).
- **Consensus prototype.** Fixed-membership crash-fault Raft with randomized managed runtime timers, SQLite snapshot/log recovery, bounded TCP/mutual-TLS peer transport, and client RBAC authorization ([scope and limits](docs/CONSENSUS.md)).

## Installation

Requires Python 3.10 or newer. The package is installed and imported as `structa`.

```bash
git clone https://github.com/ugodai/structa.git
cd structa
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[test]"
```

## Quick start

### Store and verify a DAG

```python
from structa import Atom, Genesis, DagStore, verify_store

store = DagStore("demo-dag")
store.put(Genesis.create(parameters={"origin": "demo"}))
store.put(Atom.create("account", {"balance": 5}))

report = verify_store("demo-dag")
print(report.ok, report.node_count)   # True 2
```

### Open a secure channel

Both sides run in one process here. In real use, each holds only its own private key, and you carry `hello`, `reply` and `final` over your transport.

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import Initiator, Responder, SPCPReplayStore

def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

alice_key, bob_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
alice = Initiator("alice", "bob", alice_key, public(bob_key), SPCPReplayStore("alice.db"))
bob = Responder("bob", bob_key, {"alice": public(alice_key)}, SPCPReplayStore("bob.db"))

hello = alice.start()
reply, pending = bob.respond(hello)
final, alice_channel = alice.finish(reply)
bob_channel = pending.finish(final)

frame = alice_channel.encrypt(b"hello")
print(bob_channel.decrypt(frame))     # b'hello'
```

## Project layout

| Path | Contents |
|---|---|
| [`src/`](src/) | The `structa` package |
| [`src/dag/`](src/dag/) | Provenance DAG: identity, origin, integrity and links between nodes. |
| [`src/quotient/`](src/quotient/) | Quotient and structural analysis: equivalence, operational compatibility, causality. |
| [`src/witness/`](src/witness/) | Witnessed graph: rewrite witnesses, transition graph and invariant checks. |
| [`src/anchoring/`](src/anchoring/) | Anchoring and governance: external root commitments, trust and history. |
| [`src/evidence/`](src/evidence/) | Evidence transport and recovery: authentication, exchange and replay protection. |
| [`src/consensus/`](src/consensus/) | Fixed-membership Raft prototype, SQLite recovery, mutual-TLS peer transport, and MGQ commands. |
| [`tests/`](tests/) | Test suite |
| [`formal/`](formal/) | Lean 4 formalization of T1–T3 and reproducible proof build. |
| [`examples/end_to_end.py`](examples/end_to_end.py) | DAG to recovery walkthrough, with known gaps marked |
| [`benchmarks_incremental.py`](benchmarks_incremental.py) | Incremental reachability benchmark |
| [`CHANGELOG.md`](CHANGELOG.md) | Milestone notes, design rationale and stated limits |
| [`docs/MATH.md`](docs/MATH.md) | Mathematical core |
| [`docs/MATH-SIMPLE.md`](docs/MATH-SIMPLE.md) | Mathematical core (in Ukrainian) |

## Testing

```bash
python -m pytest -q
```

## Formal verification

The Lean 4 development in [`formal/`](formal/) machine-checks:

- **T1 — minimality:** the generated equivalence closure is contained in every
  strong congruence extending the initial relation.
- **T2 — completeness of rejection:** an admissible quotient exists exactly
  when the generated closure is admissible, under either causal contract.
- **T3 — strict causality:** edge saturation extends to reachability; quotient
  paths lift between representatives; an acyclic graph has an acyclic quotient.

Build the proofs with `cd formal && lake build`. CI also runs an axiom audit.
These are proofs about the abstract mathematical model, not a verification of
the Python implementation or of the truth and completeness of supplied data.
See [`docs/MATH.md`](docs/MATH.md) for definitions and assumptions.

## Limitations

- DAG and witness storage use local filesystem or SQLite; the Raft prototype
  does not add durable multi-node transactions.
- Incremental MGQ supports transactional retractions and rollback snapshots plus
  compare-and-set revisions for concurrent writers. This remains an in-process
  reference store; it is not a distributed consensus or durable transaction protocol.
- The Python quotient implementation works on finite, explicitly declared models.
- Raft remains a fixed-membership crash-fault prototype: SQLite persistence and
  mutual-TLS peer transport are available, but snapshots, membership changes,
  automated runtime management, client authentication, and production
  operational guarantees are not.
- Integrity checks do not prove that recorded provenance is true or complete.
- `SecureLink` has no network transport adapter. SPCP rekey is a symmetric ratchet, the
  handshake guard does not stop network floods, and peer IDs are sent in clear text.
  See the [threat model](docs/THREAT_MODEL.md) and [security policy](SECURITY.md).

See [CHANGELOG.md](CHANGELOG.md) for the scope and trust boundaries of each component.

## Command line

```bash
structa check model.json --contract strict --compute-coarsest
```

The model is a JSON object with `carrier`, `partitions` (name to blocks), `tables`
(name to `[a, b, result]` rows), `observations`, `query_fields`, `edges` and an
optional `candidate` partition. The report gives the forced classes, the coarsest
strict quotient and where the candidate merges beyond either. Exit code: 0
admissible, 1 inadmissible, 2 bad input, 3 `BUDGET_EXCEEDED`.

## CometBFT

StructA can run as a CometBFT application, so that validators agree on which evidence they
have verified: see [docs/COMETBFT.md](docs/COMETBFT.md).

## License

[NFRF License, version 0.1](LICENSE), the same as the parent project
[quotient-gate](https://github.com/ugodai/quotient-gate). It restricts use and is
not an OSI-approved open-source license. The text describes itself as a draft that
may need legal review.
