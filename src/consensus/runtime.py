"""Managed thread runtime for a single Raft node."""
from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass

from .auth import AuthorizationError, ClientAuthorization, ClientIdentity
from .raft import AppendEntries, Envelope, NotLeader, RaftNode

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RaftRuntimeConfig:
    election_timeout_min_ticks: int
    election_timeout_max_ticks: int
    heartbeat_ticks: int
    tick_interval_seconds: float = 0.05
    seed: int | None = None
    max_messages_per_tick: int = 64
    snapshot_interval_entries: int | None = None

    def __post_init__(self) -> None:
        if (
            self.election_timeout_min_ticks < 2
            or self.election_timeout_max_ticks < self.election_timeout_min_ticks
            or self.heartbeat_ticks < 1
            or self.heartbeat_ticks >= self.election_timeout_min_ticks
            or self.tick_interval_seconds <= 0
            or self.max_messages_per_tick < 1
            or (
                self.snapshot_interval_entries is not None
                and self.snapshot_interval_entries < 1
            )
        ):
            raise ValueError("invalid randomized Raft runtime configuration")


@dataclass(frozen=True, slots=True)
class RuntimeMetrics:
    ticks: int = 0
    messages_received: int = 0
    messages_sent: int = 0
    send_failures: int = 0
    proposals_accepted: int = 0
    proposals_rejected: int = 0
    snapshots_created: int = 0


@dataclass(frozen=True, slots=True)
class RuntimeStatus:
    node_id: str
    role: str
    term: int
    commit_index: int
    last_applied: int
    snapshot_index: int
    leader_id: str | None
    running: bool
    metrics: RuntimeMetrics


class RaftRuntime:
    """Supervises ticks, transport delivery, proposals, snapshots, and shutdown."""

    def __init__(
        self,
        node: RaftNode,
        transport,
        config: RaftRuntimeConfig,
        *,
        authorization: ClientAuthorization | None = None,
    ):
        self.node = node
        self.transport = transport
        self.config = config
        self.authorization = authorization
        self._rng = random.Random(config.seed)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._commit_cv = threading.Condition(self._lock)
        self._election_timeout = self._random_election_timeout()
        self._election_elapsed = 0
        self._ticks = 0
        self._messages_received = 0
        self._messages_sent = 0
        self._send_failures = 0
        self._proposals_accepted = 0
        self._proposals_rejected = 0
        self._snapshots_created = 0

    def _random_election_timeout(self) -> int:
        return self._rng.randint(
            self.config.election_timeout_min_ticks,
            self.config.election_timeout_max_ticks,
        )

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("Raft runtime is already started")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            name=f"raft-runtime-{self.node.node_id}",
            daemon=False,
        )
        self._thread.start()

    def _deliver_envelopes(self, envelopes: tuple[Envelope, ...]) -> None:
        sent = 0
        failures = 0
        for envelope in envelopes:
            try:
                self.transport.send(envelope)
                sent += 1
            except Exception as error:
                failures += 1
                logger.warning(
                    "Failed to send Raft message from %s to %s: %s",
                    envelope.source,
                    envelope.target,
                    error,
                )
        if sent or failures:
            with self._lock:
                self._messages_sent += sent
                self._send_failures += failures

    def _drain_incoming(self) -> list[Envelope]:
        batch: list[Envelope] = []
        first = self.transport.receive(timeout=0.01)
        if first is None:
            return batch
        batch.append(first)
        while len(batch) < self.config.max_messages_per_tick:
            nxt = self.transport.receive(timeout=0)
            if nxt is None:
                break
            batch.append(nxt)
        return batch

    def _maybe_snapshot_locked(self) -> None:
        interval = self.config.snapshot_interval_entries
        if interval is None:
            return
        if (
            getattr(self.node, "storage", None) is None
            or getattr(self.node, "snapshot_state", None) is None
        ):
            return
        commit_index = getattr(self.node, "commit_index", -1)
        snapshot_index = getattr(self.node, "snapshot_index", -1)
        if commit_index >= 0 and (commit_index - snapshot_index) >= interval:
            if self.node.create_snapshot() is not None:
                self._snapshots_created += 1

    def _run(self) -> None:
        while not self._stop.is_set():
            incoming_batch = self._drain_incoming()
            with self._lock:
                prev_commit = getattr(self.node, "commit_index", -1)
                for incoming in incoming_batch:
                    self.node.receive(incoming.source, incoming.message)
                    self._messages_received += 1
                    if isinstance(incoming.message, AppendEntries):
                        self._election_elapsed = 0

                if self.node.role.value != "leader":
                    self.node.election_timeout = 1 << 30
                    self.node.heartbeat_interval = self.config.heartbeat_ticks
                    self._election_elapsed += 1
                    if self._election_elapsed >= self._election_timeout:
                        self.node._start_election()
                        self._election_elapsed = 0
                        self._election_timeout = self._random_election_timeout()
                    else:
                        self.node._election_elapsed = self._election_elapsed
                else:
                    self.node.tick()
                self._ticks += 1

                self._maybe_snapshot_locked()
                if getattr(self.node, "commit_index", -1) > prev_commit:
                    self._commit_cv.notify_all()
                outbox = self.node.take_outbox()

            self._deliver_envelopes(outbox)
            self._stop.wait(self.config.tick_interval_seconds)

    def propose(
        self,
        command: bytes,
        *,
        principal: ClientIdentity | None = None,
        action: str = "propose",
    ) -> int:
        if self.authorization is not None:
            if principal is None:
                raise AuthorizationError("client identity is required")
            self.authorization.authorize(principal, action)
        with self._lock:
            if self.node.role.value != "leader":
                self._proposals_rejected += 1
                raise NotLeader(self.node.leader_id)
            try:
                index = self.node.propose(command)
            except Exception:
                self._proposals_rejected += 1
                raise
            self._proposals_accepted += 1
            outbox = self.node.take_outbox()
        self._deliver_envelopes(outbox)
        return index

    def wait_for_commit(self, index: int, timeout: float = 5.0) -> bool:
        """Wait until ``node.commit_index >= index`` or ``timeout`` expires."""
        if timeout < 0:
            raise ValueError("timeout must be non-negative")
        deadline = time.monotonic() + timeout
        with self._commit_cv:
            while getattr(self.node, "commit_index", -1) < index:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    return getattr(self.node, "commit_index", -1) >= index
                self._commit_cv.wait(timeout=remaining)
            return True

    def status(self) -> RuntimeStatus:
        """Return a thread-safe snapshot of node and runtime state."""
        with self._lock:
            metrics = RuntimeMetrics(
                ticks=self._ticks,
                messages_received=self._messages_received,
                messages_sent=self._messages_sent,
                send_failures=self._send_failures,
                proposals_accepted=self._proposals_accepted,
                proposals_rejected=self._proposals_rejected,
                snapshots_created=self._snapshots_created,
            )
            return RuntimeStatus(
                node_id=self.node.node_id,
                role=self.node.role.value,
                term=getattr(self.node, "current_term", 0),
                commit_index=getattr(self.node, "commit_index", -1),
                last_applied=getattr(self.node, "last_applied", -1),
                snapshot_index=getattr(self.node, "snapshot_index", -1),
                leader_id=self.node.leader_id,
                running=self._thread is not None and self._thread.is_alive(),
                metrics=metrics,
            )

    def stop(self, timeout: float = 5.0) -> None:
        if self._thread is None:
            return
        self._stop.set()
        with self._commit_cv:
            self._commit_cv.notify_all()
        self._thread.join(timeout=timeout)
        if self._thread.is_alive():
            raise TimeoutError("Raft runtime thread did not stop")
        self._thread = None
