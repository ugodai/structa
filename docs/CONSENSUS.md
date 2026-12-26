# Raft MGQ consensus prototype

`structa.consensus` contains a deterministic, in-process prototype of fixed-
membership Raft for ordering MGQ revisions. It is intended for protocol
experimentation and failure tests, not as a deployment-ready consensus service.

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

## Not provided

The prototype has no durable Raft term, vote, or log storage; crash recovery;
socket transport; peer authentication; TLS/SPCP integration; membership changes;
read consistency API; snapshotting or log compaction; operational timeout
randomization; or production observability. A committed application command
that fails on a replica halts that replica by raising the application error.
It must not be used to protect data or to coordinate production state.

Before production consideration, this requires persistent storage and restart
recovery, independent Raft safety review, wire-protocol authentication,
fault-injection and property testing, snapshot/install support, and a defined
operational deployment and upgrade model.
