# Raft MGQ consensus prototype

`structa.consensus` contains a fixed-membership, crash-fault Raft prototype for
ordering MGQ revisions. It now includes per-node SQLite persistence and a
bounded TCP transport authenticated with mutual TLS. It is still not a
deployment-ready consensus service.

## Model and guarantees

- Crash faults only; a node may be unavailable, but nodes are not Byzantine.
- Membership is fixed for the lifetime of a cluster.
- A leader is elected by a majority. Log entries are committed only after
  replication to a majority and only when the entry belongs to the leader's
  current term. Followers apply entries in log order.
- A partition without a majority cannot commit new commands. After healing,
  Raft log matching replaces conflicting uncommitted suffixes.
- `RaftCluster` simulates deterministic ticks, message delivery, and network
  partitions. Protocol messages are in-process objects, not a wire protocol.
- `SQLiteRaftStorage` durably records term/vote, the log, and commit index in a
  local SQLite database using WAL and `synchronous=FULL`. A node restores this
  state on construction and replays committed commands from the beginning.
- `RaftTCPTransport` uses canonical bounded frames over one TLS connection per
  message. Both peers validate certificates against configured trust roots;
  certificates must include the node identity as
  `URI:urn:structa:raft:<member-id>`. The client TLS context also verifies the
  endpoint hostname. Callers remain responsible for provisioning and rotating
  keys and certificates.
- `MGQCommand` encodes append, merge, retract, and rollback requests as
  canonical StructA values. `MGQStateMachine` deduplicates request IDs and
  applies committed commands to an `IncrementalMGQ`.

All replicas must start with the same MGQ state and configuration. Commands
must use the canonical value domain supported by `structa.dag.encoding`.
Application-level validation errors are surfaced; they are not converted into
successful consensus results.

## Running the prototype

```python
from structa import MGQCommand, MGQStateMachine, RaftCluster

members = ("a", "b", "c")
machines = {member: MGQStateMachine() for member in members}
cluster = RaftCluster(
    members,
    apply_commands={member: machine.apply for member, machine in machines.items()},
)

leader = cluster.elect_leader()
command = MGQCommand.append(
    "request-1",
    nodes=("node-1",),
    observations={"node-1": {"kind": "example"}},
    query_fields=("kind",),
)
index = cluster.propose(command, leader_id=leader)
cluster.wait_for_commit(index)
```

Tests can call `set_partition(groups)`, advance with `step()`, then call `heal()`.
Election timeouts are configurable per node to make scenarios reproducible.

## Durable node and network transport

Each Raft process needs its own local database and a fresh state machine on
restart so committed commands can be replayed deterministically:

```python
from structa import RaftNode, SQLiteRaftStorage
from structa import MGQStateMachine

members = ("n1", "n2", "n3")
machine = MGQStateMachine()
storage = SQLiteRaftStorage("/var/lib/structa/raft.sqlite", members)
node = RaftNode(
    "n1",
    members,
    election_timeout=10,
    heartbeat_interval=2,
    apply_command=machine.apply,
    storage=storage,
)
```

`RaftTCPTransport` is a message adapter, not a service loop. The application
must drive `node.tick()`, deliver values returned by `transport.receive()` to
`node.receive()`, and send `node.take_outbox()` envelopes with
`transport.send()`. A transport send failure is explicit; Raft heartbeats and
the application loop must provide retries and scheduling. Election and
heartbeat settings count calls to `tick()`, not seconds.

Construct the TLS contexts with a trusted CA and each node's certificate/key.
The server context must require client certificates; the client context must
require certificate and hostname validation. SAN DNS/IP names must match the
configured endpoint host, and the URI SAN must identify the member exactly.

## Managed runtime, snapshots, and authorization

`RaftRuntime` owns a supervised node loop and randomized election timing.
`RaftRuntimeConfig` defines the election range, heartbeat cadence, bounded
per-tick receive batching (`max_messages_per_tick`), and optional periodic
compaction (`snapshot_interval_entries`); all timing is measured in ticks and
the optional seed makes tests reproducible. Node mutations and election state
are serialized under a re-entrant lock, while transport I/O runs outside the
lock so proposals do not block on receive timeouts. The runtime drains batches
of envelopes from the transport, delivers node outboxes with warning logging
and counters on send failures, rejects local proposals when the node is not
leader, exposes thread-safe `status()` (`RuntimeStatus` / `RuntimeMetrics`) and
`wait_for_commit(index, timeout)`, and shuts down through `stop()`.

`SQLiteRaftStorage` guards its connection with a re-entrant lock
(`check_same_thread=False`) so the runtime thread and proposal callers can
share one store safely within a single process. `save_snapshot()` stores a
node's application-state bytes at the committed boundary. `create_snapshot()`
records and compacts the committed prefix, while `load_snapshot()` plus
retained suffix log entries restore state and replay only the suffix. When
`snapshot_interval_entries` is set and the node has durable storage and a
snapshot encoder, `RaftRuntime` triggers compaction automatically after the
committed index advances by at least that many entries. `InstallSnapshot`
carries the snapshot to lagging followers.

`ClientAuthorization` is an allowlist for `principal -> actions` and optional
certificate SHA-256 pins. `RaftRuntime.propose()` requires a verified
`ClientIdentity` whenever a policy is configured. TLS remains responsible for
certificate chain validation; the authorization policy is responsible for
member-to-action decisions and certificate pinning.

`RaftTCPTransport.replace_tls_contexts()` hot-swaps server/client SSL contexts
under a lock for certificate rotation. Deployment code must provide the new
trust roots, peer certificates, and private keys and must coordinate overlap
with the node identity. The transport does not implement key/certificate
discovery or revocation.

## Not provided

The SQLite store is per node, must have a single owning process, and assumes a
local filesystem with working fsync;
it is not a shared database or protection against disk rollback, file loss, or
host compromise. Recovery replays the full committed log, which is not compacted
and requires deterministic state-machine application from a fresh genesis
state. The TCP adapter does not provide a production scheduler, durable message
queue, connection pooling, automatic certificate rotation/revocation, client
command authentication, snapshots, membership changes, linearizable read API,
or production observability. Fixed election timeouts are still configured by
the caller. A committed application command that fails on a replica halts that
replica by raising the application error.

Before production use, this requires independent Raft safety review, crash and
disk fault injection, long-running fault/property testing, snapshot retention
and restore verification, certificate lifecycle automation, client credential
revocation and expiry policy, backup/restore procedures, and a defined
deployment, upgrade, and observability model.
