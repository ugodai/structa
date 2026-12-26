import pytest

from structa import LogEntry, RaftNode, Role, SQLiteRaftStorage


def test_sqlite_storage_recovers_hard_state_log_and_replays_committed_commands(tmp_path):
    database = tmp_path / "raft.sqlite"
    storage = SQLiteRaftStorage(str(database), ("n1",))
    node = RaftNode(
        "n1",
        ("n1",),
        election_timeout=2,
        heartbeat_interval=1,
        storage=storage,
    )
    node.tick()
    node.tick()
    assert node.role is Role.LEADER
    index = node.propose(b"durable-command")
    assert node.commit_index == index
    term = node.current_term
    storage.close()

    replayed = []
    recovered_storage = SQLiteRaftStorage(str(database), ("n1",))
    recovered = RaftNode(
        "n1",
        ("n1",),
        election_timeout=2,
        heartbeat_interval=1,
        apply_command=replayed.append,
        storage=recovered_storage,
    )
    assert recovered.current_term == term
    assert recovered.voted_for == "n1"
    assert recovered.commit_index == index
    assert replayed == [b"durable-command"]
    recovered_storage.close()


def test_sqlite_storage_rejects_membership_change(tmp_path):
    database = tmp_path / "raft.sqlite"
    SQLiteRaftStorage(str(database), ("n1", "n2")).close()
    with pytest.raises(ValueError, match="membership"):
        SQLiteRaftStorage(str(database), ("n1", "n3"))


def test_sqlite_storage_does_not_allow_truncating_committed_entries(tmp_path):
    storage = SQLiteRaftStorage(str(tmp_path / "raft.sqlite"), ("n1",))
    node = RaftNode(
        "n1",
        ("n1",),
        election_timeout=2,
        heartbeat_interval=1,
        storage=storage,
    )
    node.tick()
    node.tick()
    index = node.propose(b"committed")
    assert index == node.commit_index
    with pytest.raises(ValueError, match="committed"):
        storage.replace_log_suffix(index, ())
    storage.close()


def test_sqlite_storage_recovers_replaced_uncommitted_suffix(tmp_path):
    storage = SQLiteRaftStorage(str(tmp_path / "raft.sqlite"), ("n1", "n2", "n3"))
    storage.persist_hard_state(2, "n1")
    storage.replace_log_suffix(
        0,
        (
            LogEntry(0, 1, b"committed"),
            LogEntry(1, 2, b"old-suffix"),
        ),
    )
    storage.persist_commit_index(0)
    storage.replace_log_suffix(1, (LogEntry(1, 2, b"repaired-suffix"),))
    restored = storage.load()
    assert restored.commit_index == 0
    assert restored.log == (
        (0, 1, b"committed"),
        (1, 2, b"repaired-suffix"),
    )
    storage.close()


def test_snapshot_creation_and_recovery_compacts_committed_log(tmp_path):
    storage = SQLiteRaftStorage(str(tmp_path / "raft.sqlite"), ("n1",))
    node = RaftNode(
        "n1",
        ("n1",),
        election_timeout=2,
        heartbeat_interval=1,
        storage=storage,
        snapshot_state=lambda: b"application-state",
        restore_snapshot=lambda state: setattr(node_state, "state", state),
    )
    node_state = type("State", (), {"state": None})()
    node.restore_snapshot = lambda state: setattr(node_state, "state", state)
    node.tick()
    node.tick()
    node.propose(b"snapshot-command")

    snapshot = node.create_snapshot()
    assert snapshot is not None
    assert snapshot[0] == 1
    storage.compact_log_through(snapshot[0])
    assert node_state.state is None
    storage.close()

    recovered_storage = SQLiteRaftStorage(str(tmp_path / "raft.sqlite"), ("n1",))
    recovered_state = type("State", (), {"state": None})()
    recovered = RaftNode(
        "n1",
        ("n1",),
        election_timeout=2,
        heartbeat_interval=1,
        storage=recovered_storage,
        restore_snapshot=lambda state: setattr(recovered_state, "state", state),
    )
    assert recovered.snapshot_index == 1
    assert recovered_state.state == b"application-state"
    assert recovered.commit_index == 1
    recovered_storage.close()
