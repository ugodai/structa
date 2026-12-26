"""Durable per-node Raft hard state and log storage."""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from dataclasses import dataclass
from typing import Iterable, Protocol

from ..dag.encoding import enc

_STORAGE_FORMAT_VERSION = b"1"


@dataclass(frozen=True, slots=True)
class PersistedRaftState:
    current_term: int
    voted_for: str | None
    commit_index: int
    log: tuple[tuple[int, int, bytes | None], ...]


@dataclass(frozen=True, slots=True)
class PersistedSnapshot:
    index: int
    term: int
    state: bytes


class RaftStorage(Protocol):
    def load(self) -> PersistedRaftState: ...

    def persist_hard_state(self, term: int, voted_for: str | None) -> None: ...

    def replace_log_suffix(
        self, start_index: int, entries: Iterable[object]
    ) -> None: ...

    def persist_commit_index(self, commit_index: int) -> None: ...
    def save_snapshot(self, index: int, term: int, state: bytes) -> None: ...
    def load_snapshot(self) -> PersistedSnapshot | None: ...
    def compact_log_through(self, index: int) -> None: ...


class SQLiteRaftStorage:
    """SQLite storage for one fixed-membership Raft node.

    Transactions use SQLite's FULL synchronous mode. Callers must keep the
    database on storage that honors fsync; this class does not protect against
    filesystem rollback or loss of the database file.
    """

    def __init__(self, path: str, members: Iterable[str]):
        member_ids = tuple(members)
        if not path:
            raise ValueError("storage path must be nonempty")
        if (
            not member_ids
            or any(not isinstance(member, str) or not member for member in member_ids)
            or len(set(member_ids)) != len(member_ids)
        ):
            raise ValueError("members must be a nonempty sequence of unique IDs")
        self._members = frozenset(member_ids)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            path, timeout=30, isolation_level=None, check_same_thread=False
        )
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS metadata ("
            "key TEXT PRIMARY KEY, value BLOB NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS hard_state ("
            "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
            "current_term INTEGER NOT NULL CHECK(current_term>=0), "
            "voted_for TEXT, commit_index INTEGER NOT NULL CHECK(commit_index>=-1))"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS log_entries ("
            "log_index INTEGER PRIMARY KEY CHECK(log_index>=0), "
            "term INTEGER NOT NULL CHECK(term>=0), command BLOB)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS snapshots ("
            "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
            "snapshot_index INTEGER NOT NULL CHECK(snapshot_index>=0), "
            "snapshot_term INTEGER NOT NULL CHECK(snapshot_term>=0), "
            "state BLOB NOT NULL)"
        )
        membership_hash = hashlib.sha256(
            enc(tuple(sorted(member_ids)))
        ).digest()
        self._transaction(
            lambda: self._initialize_membership(membership_hash)
        )

    def _initialize_membership(self, membership_hash: bytes) -> None:
        version = self._db.execute(
            "SELECT value FROM metadata WHERE key='format_version'"
        ).fetchone()
        row = self._db.execute(
            "SELECT value FROM metadata WHERE key='membership_hash'"
        ).fetchone()
        if row is None:
            if version is not None:
                raise ValueError("Raft storage is missing its membership metadata")
            self._db.execute(
                "INSERT INTO metadata(key, value) VALUES('format_version', ?)",
                (_STORAGE_FORMAT_VERSION,),
            )
            self._db.execute(
                "INSERT INTO metadata(key, value) VALUES('membership_hash', ?)",
                (membership_hash,),
            )
            self._db.execute(
                "INSERT INTO hard_state VALUES(1, 0, NULL, -1)"
            )
            return
        if version is None or version[0] != _STORAGE_FORMAT_VERSION:
            raise ValueError("unsupported Raft storage format version")
        if row[0] != membership_hash:
            raise ValueError("stored Raft membership does not match configuration")
        state = self._db.execute(
            "SELECT singleton FROM hard_state WHERE singleton=1"
        ).fetchone()
        if state is None:
            raise ValueError("Raft storage is missing hard state")

    def _transaction(self, operation) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                operation()
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def load(self) -> PersistedRaftState:
        with self._lock:
            row = self._db.execute(
                "SELECT current_term, voted_for, commit_index "
                "FROM hard_state WHERE singleton=1"
            ).fetchone()
            if row is None:
                raise ValueError("Raft storage is missing hard state")
            entries = tuple(
                (index, term, command)
                for index, term, command in self._db.execute(
                    "SELECT log_index, term, command FROM log_entries ORDER BY log_index"
                )
            )
            snapshot = self.load_snapshot()
        first_expected = 0 if snapshot is None else snapshot.index + 1
        if any(
            index != first_expected + offset
            for offset, (index, _, _) in enumerate(entries)
        ):
            raise ValueError("stored Raft log is not contiguous")
        current_term, voted_for, commit_index = row
        if snapshot is not None:
            if commit_index < snapshot.index:
                raise ValueError("stored commit index is behind the snapshot")
        elif commit_index >= len(entries):
            raise ValueError("stored commit index is beyond the Raft log")
        if any(
            term > current_term
            or (index > 0 and term < entries[index - 1][1])
            or (command is not None and not isinstance(command, bytes))
            for index, term, command in entries
        ):
            raise ValueError("stored Raft log is invalid")
        return PersistedRaftState(current_term, voted_for, commit_index, entries)

    def persist_hard_state(self, term: int, voted_for: str | None) -> None:
        if type(term) is not int or term < 0:
            raise ValueError("term must be a nonnegative integer")
        if voted_for is not None and (
            not isinstance(voted_for, str) or voted_for not in self._members
        ):
            raise ValueError("vote must name a configured member")

        def update() -> None:
            current = self._db.execute(
                "SELECT current_term, voted_for FROM hard_state WHERE singleton=1"
            ).fetchone()
            if current is None or term < current[0]:
                raise ValueError("Raft term cannot move backwards")
            if term == current[0] and current[1] is not None and voted_for != current[1]:
                raise ValueError("vote cannot change within a Raft term")
            self._db.execute(
                "UPDATE hard_state SET current_term=?, voted_for=? WHERE singleton=1",
                (term, voted_for),
            )

        self._transaction(update)

    def replace_log_suffix(
        self, start_index: int, entries: Iterable[object]
    ) -> None:
        replacement = tuple(entries)
        if type(start_index) is not int or start_index < 0:
            raise ValueError("log start index must be nonnegative")
        if any(getattr(entry, "index", None) != start_index + offset
               for offset, entry in enumerate(replacement)):
            raise ValueError("replacement log entries must be contiguous")
        if any(
            type(getattr(entry, "term", None)) is not int
            or entry.term < 0
            or (entry.command is not None and not isinstance(entry.command, bytes))
            for entry in replacement
        ):
            raise ValueError("invalid Raft log entry")
        if any(
            replacement[index].term > replacement[index + 1].term
            for index in range(len(replacement) - 1)
        ):
            raise ValueError("Raft log terms must be nondecreasing")

        def update() -> None:
            hard = self._db.execute(
                "SELECT current_term, commit_index FROM hard_state WHERE singleton=1"
            ).fetchone()
            if hard is None:
                raise ValueError("Raft storage is missing hard state")
            if start_index <= hard[1]:
                raise ValueError("cannot replace a committed Raft log entry")
            if any(entry.term > hard[0] for entry in replacement):
                raise ValueError("log entry term exceeds current term")
            current_length = self._db.execute(
                "SELECT COALESCE(MAX(log_index)+1, 0) FROM log_entries"
            ).fetchone()[0]
            if start_index > current_length:
                raise ValueError("Raft log replacement would create a gap")
            if start_index > 0 and replacement:
                previous = self._db.execute(
                    "SELECT term FROM log_entries WHERE log_index=?",
                    (start_index - 1,),
                ).fetchone()
                if previous is None or previous[0] > replacement[0].term:
                    raise ValueError("Raft log terms must be nondecreasing")
            self._db.execute(
                "DELETE FROM log_entries WHERE log_index>=?", (start_index,)
            )
            self._db.executemany(
                "INSERT INTO log_entries(log_index, term, command) VALUES(?,?,?)",
                ((entry.index, entry.term, entry.command) for entry in replacement),
            )

        self._transaction(update)

    def persist_commit_index(self, commit_index: int) -> None:
        if type(commit_index) is not int or commit_index < -1:
            raise ValueError("commit index must be at least -1")

        def update() -> None:
            row = self._db.execute(
                "SELECT commit_index FROM hard_state WHERE singleton=1"
            ).fetchone()
            last_log_index = self._db.execute(
                "SELECT COALESCE(MAX(log_index), -1) FROM log_entries"
            ).fetchone()[0]
            if row is None or commit_index < row[0] or commit_index > last_log_index:
                raise ValueError("invalid Raft commit index")
            self._db.execute(
                "UPDATE hard_state SET commit_index=? WHERE singleton=1",
                (commit_index,),
            )

        self._transaction(update)

    def save_snapshot(self, index: int, term: int, state: bytes) -> None:
        if type(index) is not int or index < 0:
            raise ValueError("snapshot index must be nonnegative")
        if type(term) is not int or term < 0:
            raise ValueError("snapshot term must be nonnegative")
        if not isinstance(state, bytes):
            raise TypeError("snapshot state must be bytes")

        def update() -> None:
            row = self._db.execute(
                "SELECT commit_index FROM hard_state WHERE singleton=1"
            ).fetchone()
            if row is None or index > row[0]:
                raise ValueError("snapshot index exceeds committed log index")
            self._db.execute(
                "INSERT INTO snapshots(singleton,snapshot_index,snapshot_term,state) "
                "VALUES(1,?,?,?) "
                "ON CONFLICT(singleton) DO UPDATE SET "
                "snapshot_index=excluded.snapshot_index,"
                "snapshot_term=excluded.snapshot_term,state=excluded.state",
                (index, term, state),
            )

        self._transaction(update)

    def load_snapshot(self) -> PersistedSnapshot | None:
        with self._lock:
            row = self._db.execute(
                "SELECT snapshot_index,snapshot_term,state "
                "FROM snapshots WHERE singleton=1"
            ).fetchone()
        if row is None:
            return None
        return PersistedSnapshot(row[0], row[1], row[2])

    def compact_log_through(self, index: int) -> None:
        if type(index) is not int or index < 0:
            raise ValueError("compaction index must be nonnegative")

        def update() -> None:
            snapshot = self._db.execute(
                "SELECT snapshot_index FROM snapshots WHERE singleton=1"
            ).fetchone()
            committed = self._db.execute(
                "SELECT commit_index FROM hard_state WHERE singleton=1"
            ).fetchone()
            if snapshot is None or snapshot[0] != index:
                raise ValueError("snapshot must exist at the compaction index")
            if committed is None or index > committed[0]:
                raise ValueError("cannot compact uncommitted log entries")
            self._db.execute(
                "DELETE FROM log_entries WHERE log_index<=?", (index,)
            )

        self._transaction(update)

    def close(self) -> None:
        with self._lock:
            self._db.close()
