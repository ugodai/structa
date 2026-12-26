"""Managed thread runtime for a single Raft node."""
from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .auth import AuthorizationError, ClientIdentity, ClientAuthorization
from .raft import AppendEntries, Envelope, NotLeader, RaftNode


@dataclass(frozen=True, slots=True)
class RaftRuntimeConfig:
    election_timeout_min_ticks: int
    election_timeout_max_ticks: int
    heartbeat_ticks: int
    tick_interval_seconds: float = 0.05
    seed: int | None = None

    def __post_init__(self) -> None:
        if (
            self.election_timeout_min_ticks < 2
            or self.election_timeout_max_ticks < self.election_timeout_min_ticks
            or self.heartbeat_ticks < 1
            or self.heartbeat_ticks >= self.election_timeout_min_ticks
            or self.tick_interval_seconds <= 0
        ):
            raise ValueError("invalid randomized Raft runtime configuration")


class RaftRuntime:
    """Supervises ticks, transport delivery, proposals, and shutdown."""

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
        self._proposal_lock = threading.Lock()
        self._election_timeout = self._random_election_timeout()
        self._election_elapsed = 0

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

    def _deliver_outbox(self) -> None:
        for envelope in self.node.take_outbox():
            try:
                self.transport.send(envelope)
            except Exception:
                continue

    def _run(self) -> None:
        while not self._stop.is_set():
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
            incoming = self.transport.receive(timeout=0.01)
            if incoming is not None:
                self.node.receive(incoming.source, incoming.message)
                if isinstance(incoming.message, AppendEntries):
                    self._election_elapsed = 0
            self._deliver_outbox()
            time.sleep(self.config.tick_interval_seconds)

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
        with self._proposal_lock:
            if self.node.role.value != "leader":
                raise NotLeader(self.node.leader_id)
            index = self.node.propose(command)
            self._deliver_outbox()
            return index

    def stop(self, timeout: float = 5.0) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._thread.join(timeout=timeout)
        if self._thread.is_alive():
            raise TimeoutError("Raft runtime thread did not stop")
        self._thread = None
