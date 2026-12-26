import logging
import queue
import threading
import time

import pytest
from structa import (
    Envelope,
    MGQCommand,
    MGQStateMachine,
    NotLeader,
    RaftNode,
    RaftRuntime,
    RaftRuntimeConfig,
    RequestVote,
    RuntimeStatus,
    SQLiteRaftStorage,
)


class QueueTransport:
    def __init__(self, *, fail_send: bool = False):
        self.incoming: queue.Queue[Envelope] = queue.Queue()
        self.sent: list[Envelope] = []
        self.fail_send = fail_send

    def send(self, envelope: Envelope) -> None:
        if self.fail_send:
            raise RuntimeError("simulated transport failure")
        self.sent.append(envelope)

    def receive(self, timeout: float | None = None) -> Envelope | None:
        if timeout == 0:
            try:
                return self.incoming.get_nowait()
            except queue.Empty:
                return None
        try:
            return self.incoming.get(timeout=timeout)
        except queue.Empty:
            return None


def _make_fake_leader():
    class FakeLeader:
        def __init__(self):
            self.node_id = "n1"
            self.role = type("Role", (), {"value": "leader"})()
            self.leader_id = "n1"
            self.current_term = 2
            self.commit_index = -1
            self.last_applied = -1
            self.snapshot_index = -1
            self.election_timeout = 10
            self.heartbeat_interval = 2
            self.received = 0
            self.outbox: list[Envelope] = []

        def tick(self):
            self.outbox.append(Envelope("n1", "n2", RequestVote(2, "n1", -1, 0)))

        def receive(self, source, message):
            self.received += 1

        def propose(self, command):
            self.commit_index += 1
            self.last_applied = self.commit_index
            return self.commit_index

        def take_outbox(self):
            items = tuple(self.outbox)
            self.outbox.clear()
            return items

    return FakeLeader()


def test_runtime_config_validates_production_options():
    with pytest.raises(ValueError):
        RaftRuntimeConfig(2, 4, 1, max_messages_per_tick=0)
    with pytest.raises(ValueError):
        RaftRuntimeConfig(2, 4, 1, snapshot_interval_entries=0)


def test_runtime_drains_incoming_batch_and_tracks_metrics(caplog):
    node = _make_fake_leader()
    transport = QueueTransport(fail_send=True)
    for _ in range(5):
        transport.incoming.put(Envelope("n2", "n1", RequestVote(1, "n2", -1, 0)))

    runtime = RaftRuntime(
        node,
        transport,
        RaftRuntimeConfig(
            election_timeout_min_ticks=5,
            election_timeout_max_ticks=8,
            heartbeat_ticks=2,
            tick_interval_seconds=0.005,
            max_messages_per_tick=3,
        ),
    )
    with caplog.at_level(logging.WARNING):
        runtime.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and runtime.status().metrics.messages_received < 5:
            time.sleep(0.01)
        runtime.stop()

    status = runtime.status()
    assert isinstance(status, RuntimeStatus)
    assert not status.running
    assert status.metrics.messages_received == 5
    assert status.metrics.ticks >= 2
    assert status.metrics.send_failures >= 1
    assert any("Failed to send Raft message" in rec.message for rec in caplog.records)


def test_runtime_wait_for_commit_and_proposal_metrics():
    node = _make_fake_leader()
    transport = QueueTransport()
    runtime = RaftRuntime(
        node,
        transport,
        RaftRuntimeConfig(5, 8, 2, tick_interval_seconds=0.005),
    )
    runtime.start()
    try:
        assert not runtime.wait_for_commit(0, timeout=0.02)
        idx = runtime.propose(b"cmd-1")
        assert idx == 0
        assert runtime.wait_for_commit(0, timeout=1.0)

        node.role = type("Role", (), {"value": "follower"})()
        with pytest.raises(NotLeader):
            runtime.propose(b"cmd-2")
    finally:
        runtime.stop()

    status = runtime.status()
    assert status.metrics.proposals_accepted == 1
    assert status.metrics.proposals_rejected == 1


def test_runtime_concurrent_propose_and_background_loop():
    node = _make_fake_leader()
    transport = QueueTransport()
    runtime = RaftRuntime(
        node,
        transport,
        RaftRuntimeConfig(5, 8, 2, tick_interval_seconds=0.002),
    )
    runtime.start()
    errors: list[Exception] = []
    results: list[int] = []
    lock = threading.Lock()

    def worker():
        try:
            for _ in range(25):
                idx = runtime.propose(b"cmd")
                with lock:
                    results.append(idx)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
    runtime.stop()

    assert not errors
    assert sorted(results) == list(range(100))
    assert runtime.status().metrics.proposals_accepted == 100


def test_runtime_automatic_snapshot_compaction(tmp_path):
    storage = SQLiteRaftStorage(str(tmp_path / "raft.sqlite"), ("n1",))
    machine = MGQStateMachine()
    node = RaftNode(
        "n1",
        ("n1",),
        election_timeout=2,
        heartbeat_interval=1,
        apply_command=machine.apply,
        storage=storage,
        snapshot_state=lambda: b"snap-v1",
    )
    node._become_leader()
    transport = QueueTransport()
    runtime = RaftRuntime(
        node,
        transport,
        RaftRuntimeConfig(
            election_timeout_min_ticks=5,
            election_timeout_max_ticks=8,
            heartbeat_ticks=2,
            tick_interval_seconds=0.005,
            snapshot_interval_entries=2,
        ),
    )
    runtime.start()
    try:
        for i in range(2):
            cmd = MGQCommand.append(
                f"req-{i}",
                nodes=(f"x{i}",),
                observations={f"x{i}": {"kind": "a"}},
                query_fields=("kind",),
            )
            runtime.propose(cmd)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and runtime.status().metrics.snapshots_created < 1:
            time.sleep(0.01)
    finally:
        runtime.stop()

    status = runtime.status()
    assert status.metrics.snapshots_created >= 1
    assert status.snapshot_index == 2
    loaded = storage.load_snapshot()
    assert loaded is not None
    assert loaded.index == 2
    assert loaded.state == b"snap-v1"
    storage.close()
