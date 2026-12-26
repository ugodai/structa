"""Deterministic fixed-membership Raft prototype for MGQ revision commands.

The implementation models crash faults only. Node state is volatile and messages
are in-process objects; this module is a protocol test harness, not a network or
durable consensus service.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Iterable, Mapping

from .storage import RaftStorage


class RaftError(RuntimeError):
    pass


class NotLeader(RaftError):
    def __init__(self, leader_id: str | None):
        self.leader_id = leader_id
        super().__init__(f"not leader; known leader is {leader_id!r}")


class ConsensusInvariantError(RaftError):
    pass


class Role(str, Enum):
    FOLLOWER = "follower"
    CANDIDATE = "candidate"
    LEADER = "leader"


@dataclass(frozen=True, slots=True)
class LogEntry:
    index: int
    term: int
    command: bytes | None


@dataclass(frozen=True, slots=True)
class RequestVote:
    term: int
    candidate_id: str
    last_log_index: int
    last_log_term: int


@dataclass(frozen=True, slots=True)
class VoteResponse:
    term: int
    granted: bool


@dataclass(frozen=True, slots=True)
class AppendEntries:
    term: int
    leader_id: str
    previous_index: int
    previous_term: int
    entries: tuple[LogEntry, ...]
    leader_commit: int


@dataclass(frozen=True, slots=True)
class AppendResponse:
    term: int
    success: bool
    match_index: int
    conflict_index: int


@dataclass(frozen=True, slots=True)
class InstallSnapshot:
    term: int
    leader_id: str
    last_included_index: int
    last_included_term: int
    state: bytes


RaftMessage = RequestVote | VoteResponse | AppendEntries | AppendResponse | InstallSnapshot


@dataclass(frozen=True, slots=True)
class Envelope:
    source: str
    target: str
    message: RaftMessage


class RaftNode:
    def __init__(
        self,
        node_id: str,
        members: Iterable[str],
        *,
        election_timeout: int,
        heartbeat_interval: int,
        apply_command: Callable[[bytes], object] | None = None,
        storage: RaftStorage | None = None,
        snapshot_state: Callable[[], bytes] | None = None,
        restore_snapshot: Callable[[bytes], None] | None = None,
    ):
        member_tuple = tuple(members)
        if (
            not node_id
            or any(not member for member in member_tuple)
            or len(set(member_tuple)) != len(member_tuple)
        ):
            raise ValueError("member IDs must be unique and nonempty")
        if node_id not in member_tuple:
            raise ValueError("node must be in the fixed membership")
        if len(member_tuple) < 1:
            raise ValueError("membership cannot be empty")
        if election_timeout < 2 or heartbeat_interval < 1:
            raise ValueError("timeouts must be positive; elections need at least two ticks")
        if heartbeat_interval >= election_timeout:
            raise ValueError("heartbeat interval must be shorter than election timeout")
        self.node_id = node_id
        self.members = member_tuple
        self.quorum = len(member_tuple) // 2 + 1
        self.election_timeout = election_timeout
        self.heartbeat_interval = heartbeat_interval
        self.apply_command = apply_command
        self.storage = storage
        self.snapshot_state = snapshot_state
        self.restore_snapshot = restore_snapshot
        self.snapshot_index = -1
        self.snapshot_term = 0

        self.current_term = 0
        self.voted_for: str | None = None
        self.role = Role.FOLLOWER
        self.leader_id: str | None = None
        self.log: list[LogEntry] = []
        self.commit_index = -1
        self.last_applied = -1
        self.applied_results: list[tuple[int, object]] = []

        self._election_elapsed = 0
        self._heartbeat_elapsed = 0
        self._votes_received: set[str] = set()
        self._next_index: dict[str, int] = {}
        self._match_index: dict[str, int] = {}
        self._outbox: list[Envelope] = []
        if self.storage is not None:
            persisted = self.storage.load()
            if persisted.voted_for is not None and persisted.voted_for not in self.members:
                raise ValueError("stored vote is not in the fixed membership")
            self.current_term = persisted.current_term
            self.voted_for = persisted.voted_for
            self.commit_index = persisted.commit_index
            retained = [
                LogEntry(index, term, command)
                for index, term, command in persisted.log
            ]
            snapshot = self.storage.load_snapshot()
            if snapshot is not None:
                self.snapshot_index = snapshot.index
                self.snapshot_term = snapshot.term
                self.last_applied = snapshot.index
                if self.restore_snapshot is not None:
                    self.restore_snapshot(snapshot.state)
                if retained and retained[0].index != snapshot.index + 1:
                    raise ConsensusInvariantError("stored snapshot is not consistent with retained log")
                self.log = [
                    LogEntry(snapshot.index, snapshot.term, None),
                    *retained,
                ]
                if snapshot.index >= self.commit_index:
                    self.commit_index = max(self.commit_index, snapshot.index)
            else:
                self.log = retained
            self._apply_committed()

    @property
    def last_log_index(self) -> int:
        return len(self.log) - 1

    @property
    def last_log_term(self) -> int:
        return self.log[-1].term if self.log else 0

    def take_outbox(self) -> tuple[Envelope, ...]:
        messages = tuple(self._outbox)
        self._outbox.clear()
        return messages

    def create_snapshot(self) -> tuple[int, int, bytes] | None:
        """Persist and compact a snapshot at the committed log boundary."""
        if self.storage is None:
            raise RaftError("snapshotting requires durable Raft storage")
        if self.snapshot_state is None:
            raise RaftError("snapshot state encoder is required")
        if self.commit_index < 0:
            return None
        entry = self.log[self.commit_index]
        state = self.snapshot_state()
        if not isinstance(state, bytes):
            raise TypeError("snapshot state encoder must return bytes")
        self.storage.save_snapshot(self.commit_index, entry.term, state)
        self.storage.compact_log_through(self.commit_index)
        self.snapshot_index = self.commit_index
        self.snapshot_term = entry.term
        return self.snapshot_index, self.snapshot_term, state

    def _send(self, target: str, message: RaftMessage) -> None:
        if target != self.node_id:
            self._outbox.append(Envelope(self.node_id, target, message))

    def _send_append(self, peer: str) -> None:
        next_index = self._next_index[peer]
        if (
            next_index <= self.snapshot_index
            and self.snapshot_index >= 0
            and self.snapshot_state is not None
        ):
            state = self.snapshot_state()
            self._send(
                peer,
                InstallSnapshot(
                    self.current_term,
                    self.node_id,
                    self.snapshot_index,
                    self.snapshot_term,
                    state,
                ),
            )
            return
        previous_index = next_index - 1
        previous_term = self.log[previous_index].term if previous_index >= 0 else 0
        self._send(
            peer,
            AppendEntries(
                self.current_term,
                self.node_id,
                previous_index,
                previous_term,
                tuple(self.log[next_index:]),
                self.commit_index,
            ),
        )

    def _become_follower(self, term: int, leader_id: str | None = None) -> None:
        if term > self.current_term:
            if self.storage is not None:
                self.storage.persist_hard_state(term, None)
            self.current_term = term
            self.voted_for = None
        self.role = Role.FOLLOWER
        self.leader_id = leader_id
        self._votes_received.clear()
        self._election_elapsed = 0
        self._heartbeat_elapsed = 0

    def _start_election(self) -> None:
        new_term = self.current_term + 1
        if self.storage is not None:
            self.storage.persist_hard_state(new_term, self.node_id)
        self.current_term = new_term
        self.role = Role.CANDIDATE
        self.leader_id = None
        self.voted_for = self.node_id
        self._votes_received = {self.node_id}
        self._election_elapsed = 0
        request = RequestVote(
            self.current_term,
            self.node_id,
            self.last_log_index,
            self.last_log_term,
        )
        for peer in self.members:
            self._send(peer, request)
        if len(self._votes_received) >= self.quorum:
            self._become_leader()

    def _become_leader(self) -> None:
        entry = LogEntry(len(self.log), self.current_term, None)
        if self.storage is not None:
            self.storage.replace_log_suffix(entry.index, (entry,))
        self.role = Role.LEADER
        self.leader_id = self.node_id
        self._heartbeat_elapsed = 0
        self._next_index = {peer: len(self.log) for peer in self.members if peer != self.node_id}
        self._match_index = {peer: -1 for peer in self.members if peer != self.node_id}
        self._match_index[self.node_id] = self.last_log_index
        self.log.append(entry)
        self._match_index[self.node_id] = self.last_log_index
        for peer in self.members:
            if peer != self.node_id:
                self._send_append(peer)
        self._advance_commit()

    def tick(self) -> None:
        if self.role is Role.LEADER:
            self._heartbeat_elapsed += 1
            if self._heartbeat_elapsed >= self.heartbeat_interval:
                self._heartbeat_elapsed = 0
                for peer in self.members:
                    if peer != self.node_id:
                        self._send_append(peer)
            return
        self._election_elapsed += 1
        if self._election_elapsed >= self.election_timeout:
            self._start_election()

    def propose(self, command: bytes) -> int:
        if self.role is not Role.LEADER:
            raise NotLeader(self.leader_id)
        if not isinstance(command, bytes):
            raise TypeError("Raft commands must be canonical bytes")
        entry = LogEntry(len(self.log), self.current_term, command)
        if self.storage is not None:
            self.storage.replace_log_suffix(entry.index, (entry,))
        self.log.append(entry)
        self._match_index[self.node_id] = self.last_log_index
        for peer in self.members:
            if peer != self.node_id:
                self._send_append(peer)
        self._advance_commit()
        return self.last_log_index

    def _advance_commit(self) -> bool:
        for index in range(self.last_log_index, self.commit_index, -1):
            if self.log[index].term != self.current_term:
                continue
            replicated = sum(
                self._match_index.get(member, -1) >= index for member in self.members
            )
            if replicated >= self.quorum:
                if self.storage is not None:
                    self.storage.persist_commit_index(index)
                self.commit_index = index
                self._apply_committed()
                for peer in self.members:
                    if peer != self.node_id:
                        self._send_append(peer)
                return True
        return False

    def _apply_committed(self) -> None:
        while self.last_applied < self.commit_index:
            index = self.last_applied + 1
            entry = self.log[index]
            if entry.command is None:
                self.last_applied = index
                continue
            result = self.apply_command(entry.command) if self.apply_command else entry.command
            self.applied_results.append((index, result))
            self.last_applied = index

    def receive(self, source: str, message: RaftMessage) -> None:
        if source not in self.members or source == self.node_id:
            raise ValueError("message source is not another cluster member")
        if isinstance(message, RequestVote):
            self._receive_request_vote(source, message)
        elif isinstance(message, VoteResponse):
            self._receive_vote_response(source, message)
        elif isinstance(message, AppendEntries):
            self._receive_append_entries(source, message)
        elif isinstance(message, AppendResponse):
            self._receive_append_response(source, message)
        elif isinstance(message, InstallSnapshot):
            self._receive_install_snapshot(source, message)
        else:
            raise TypeError("unsupported Raft message")

    def _receive_request_vote(self, source: str, message: RequestVote) -> None:
        if message.candidate_id != source:
            raise ConsensusInvariantError("vote candidate does not match message source")
        if message.term < self.current_term:
            self._send(source, VoteResponse(self.current_term, False))
            return
        if message.term > self.current_term:
            self._become_follower(message.term)
        candidate_is_up_to_date = (
            message.last_log_term > self.last_log_term
            or (
                message.last_log_term == self.last_log_term
                and message.last_log_index >= self.last_log_index
            )
        )
        can_vote = self.voted_for is None or self.voted_for == message.candidate_id
        granted = can_vote and candidate_is_up_to_date
        if granted:
            if self.storage is not None:
                self.storage.persist_hard_state(self.current_term, message.candidate_id)
            self.voted_for = message.candidate_id
            self.role = Role.FOLLOWER
            self.leader_id = None
            self._election_elapsed = 0
        self._send(source, VoteResponse(self.current_term, granted))

    def _receive_vote_response(self, source: str, message: VoteResponse) -> None:
        if message.term > self.current_term:
            self._become_follower(message.term)
            return
        if (
            message.term == self.current_term
            and self.role is Role.CANDIDATE
            and message.granted
        ):
            self._votes_received.add(source)
            if len(self._votes_received) >= self.quorum:
                self._become_leader()

    def _receive_append_entries(self, source: str, message: AppendEntries) -> None:
        if message.leader_id != source:
            raise ConsensusInvariantError("append leader does not match message source")
        if message.previous_index < -1:
            raise ConsensusInvariantError("leader sent an invalid previous index")
        if message.term < self.current_term:
            self._send(
                source,
                AppendResponse(self.current_term, False, -1, len(self.log)),
            )
            return
        if message.term > self.current_term or self.role is not Role.FOLLOWER:
            self._become_follower(message.term, message.leader_id)
        else:
            self.leader_id = message.leader_id
            self._election_elapsed = 0

        if (
            message.previous_index >= len(self.log)
            or (
                message.previous_index >= 0
                and self.log[message.previous_index].term != message.previous_term
            )
        ):
            conflict = min(message.previous_index, len(self.log))
            self._send(
                source,
                AppendResponse(self.current_term, False, -1, max(conflict, 0)),
            )
            return

        new_log = self.log.copy()
        expected_index = message.previous_index + 1
        for entry in message.entries:
            if entry.index != expected_index:
                raise ConsensusInvariantError("leader sent a malformed log index")
            expected_index += 1
            if entry.index < len(new_log):
                current = new_log[entry.index]
                if current.term != entry.term:
                    if entry.index <= self.commit_index:
                        raise ConsensusInvariantError(
                            "leader attempted to replace a committed log entry"
                        )
                    del new_log[entry.index:]
                elif current.command != entry.command:
                    raise ConsensusInvariantError(
                        "same index and term contain different commands"
                    )
            if entry.index == len(new_log):
                new_log.append(entry)
            elif entry.index > len(new_log):
                raise ConsensusInvariantError("leader sent a noncontiguous log")

        if new_log != self.log:
            first_changed = next(
                (
                    index
                    for index, (old, new) in enumerate(zip(self.log, new_log))
                    if old != new
                ),
                min(len(self.log), len(new_log)),
            )
            if self.storage is not None:
                self.storage.replace_log_suffix(
                    first_changed, new_log[first_changed:]
                )
            self.log = new_log
        matched = message.previous_index + len(message.entries)
        if message.leader_commit > self.commit_index:
            new_commit_index = min(message.leader_commit, self.last_log_index)
            if self.storage is not None:
                self.storage.persist_commit_index(new_commit_index)
            self.commit_index = new_commit_index
        self._apply_committed()
        self._send(
            source,
            AppendResponse(self.current_term, True, matched, len(self.log)),
        )

    def _receive_append_response(self, source: str, message: AppendResponse) -> None:
        if message.term > self.current_term:
            self._become_follower(message.term)
            return
        if message.term != self.current_term or self.role is not Role.LEADER:
            return
        if message.success:
            self._match_index[source] = max(
                self._match_index.get(source, -1), message.match_index
            )
            self._next_index[source] = self._match_index[source] + 1
            self._advance_commit()
        else:
            self._next_index[source] = max(
                0, min(self._next_index[source] - 1, message.conflict_index)
            )
            self._send_append(source)

    def _receive_install_snapshot(
        self, source: str, message: InstallSnapshot
    ) -> None:
        if message.leader_id != source:
            raise ConsensusInvariantError("snapshot leader does not match message source")
        if message.term < self.current_term:
            self._send(
                source,
                AppendResponse(self.current_term, False, -1, len(self.log)),
            )
            return
        if message.term > self.current_term or self.role is not Role.FOLLOWER:
            self._become_follower(message.term, message.leader_id)
        else:
            self.leader_id = message.leader_id
            self._election_elapsed = 0
        if (
            type(message.last_included_index) is not int
            or message.last_included_index < 0
            or type(message.last_included_term) is not int
            or message.last_included_term < 0
            or not isinstance(message.state, bytes)
        ):
            raise ConsensusInvariantError("leader sent an invalid snapshot")
        if message.last_included_index < self.snapshot_index:
            self._send(
                source,
                AppendResponse(
                    self.current_term,
                    True,
                    max(message.last_included_index, self.snapshot_index),
                    len(self.log),
                ),
            )
            return
        if self.storage is not None:
            if self.commit_index > message.last_included_index:
                raise ConsensusInvariantError(
                    "snapshot attempted to roll back committed state"
                )
            self.storage.save_snapshot(
                message.last_included_index,
                message.last_included_term,
                message.state,
            )
            self.storage.compact_log_through(message.last_included_index)
        if self.restore_snapshot is not None:
            self.restore_snapshot(message.state)
        self.snapshot_index = message.last_included_index
        self.snapshot_term = message.last_included_term
        retained = [
            entry
            for entry in self.log
            if entry.index > message.last_included_index
        ]
        self.log = [
            LogEntry(
                message.last_included_index,
                message.last_included_term,
                None,
            ),
            *retained,
        ]
        if self.commit_index < message.last_included_index:
            self.commit_index = message.last_included_index
            if self.storage is not None:
                self.storage.persist_commit_index(self.commit_index)
        self.last_applied = message.last_included_index
        self._send(
            source,
            AppendResponse(
                self.current_term,
                True,
                message.last_included_index,
                len(self.log),
            ),
        )


class RaftCluster:
    """Deterministic in-process network for fixed-membership Raft tests."""

    def __init__(
        self,
        members: Iterable[str],
        *,
        election_timeouts: Mapping[str, int] | None = None,
        heartbeat_interval: int = 1,
        apply_commands: Mapping[str, Callable[[bytes], object]] | None = None,
    ):
        members = tuple(members)
        if not members or len(set(members)) != len(members) or any(not m for m in members):
            raise ValueError("members must be a nonempty sequence of unique IDs")
        timeouts = (
            {member: 3 + 2 * index for index, member in enumerate(members)}
            if election_timeouts is None
            else election_timeouts
        )
        if set(timeouts) != set(members):
            raise ValueError("an election timeout is required for every member")
        self.members = members
        self.nodes = {
            member: RaftNode(
                member,
                members,
                election_timeout=timeouts[member],
                heartbeat_interval=heartbeat_interval,
                apply_command=(apply_commands or {}).get(member),
            )
            for member in members
        }
        self._messages: deque[Envelope] = deque()
        self._blocked_links: set[tuple[str, str]] = set()
        self.dropped_messages = 0
        self.steps = 0

    @property
    def leaders(self) -> tuple[str, ...]:
        return tuple(
            member for member, node in self.nodes.items() if node.role is Role.LEADER
        )

    @property
    def leader_id(self) -> str | None:
        leaders = self.leaders
        return leaders[0] if len(leaders) == 1 else None

    def set_partition(self, groups: Iterable[Iterable[str]]) -> None:
        groups = tuple(tuple(group) for group in groups)
        flattened = [member for group in groups for member in group]
        if len(flattened) != len(set(flattened)) or set(flattened) != set(self.members):
            raise ValueError("partition groups must cover every member exactly once")
        self._blocked_links = {
            (left, right)
            for left_index, left_group in enumerate(groups)
            for right_index, right_group in enumerate(groups)
            if left_index != right_index
            for left in left_group
            for right in right_group
        }

    def heal(self) -> None:
        self._blocked_links.clear()

    def _collect_outboxes(self) -> None:
        for node in self.nodes.values():
            self._messages.extend(node.take_outbox())

    def _deliver(self) -> int:
        delivered = 0
        self._collect_outboxes()
        while self._messages:
            envelope = self._messages.popleft()
            if (envelope.source, envelope.target) in self._blocked_links:
                self.dropped_messages += 1
                continue
            self.nodes[envelope.target].receive(envelope.source, envelope.message)
            delivered += 1
            self._collect_outboxes()
        return delivered

    def step(self, count: int = 1) -> None:
        if count < 0:
            raise ValueError("step count cannot be negative")
        for _ in range(count):
            self.steps += 1
            for node in self.nodes.values():
                node.tick()
            self._deliver()

    def elect_leader(self, max_steps: int = 100) -> str:
        for _ in range(max_steps):
            if self.leader_id is not None:
                return self.leader_id
            self.step()
        raise TimeoutError("no single leader elected before the step limit")

    def propose(self, command: bytes, leader_id: str | None = None) -> int:
        selected = self.leader_id if leader_id is None else leader_id
        if selected is None:
            raise NotLeader(None)
        if selected not in self.nodes:
            raise ValueError(f"unknown cluster member: {selected!r}")
        node = self.nodes[selected]
        index = node.propose(command)
        self._deliver()
        return index

    def wait_for_commit(self, index: int, max_steps: int = 100) -> None:
        for _ in range(max_steps):
            if all(node.commit_index >= index for node in self.nodes.values()):
                return
            self.step()
        raise TimeoutError(f"log index {index} did not commit on every member")
