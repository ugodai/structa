import pytest

from structa import (
    MGQCommand,
    MGQCommandResult,
    MGQStateMachine,
    NotLeader,
    RaftCluster,
    Role,
)


MEMBERS = ("n1", "n2", "n3")
TIMEOUTS = {"n1": 3, "n2": 5, "n3": 7}


def mgq_cluster():
    machines = {member: MGQStateMachine() for member in MEMBERS}
    cluster = RaftCluster(
        MEMBERS,
        election_timeouts=TIMEOUTS,
        apply_commands={member: machine.apply for member, machine in machines.items()},
    )
    return cluster, machines


def test_election_replicates_mgq_append_merge_and_rollback_on_every_replica():
    cluster, machines = mgq_cluster()
    leader_id = cluster.elect_leader()
    assert cluster.leaders == (leader_id,)

    append = MGQCommand.append(
        "append-1",
        nodes=("a", "b"),
        observations={"a": {"kind": "same"}, "b": {"kind": "same"}},
        query_fields=("kind",),
    )
    append_index = cluster.propose(append)
    cluster.wait_for_commit(append_index)

    merge_index = cluster.propose(MGQCommand.merge("merge-1", ("a", "b")))
    cluster.wait_for_commit(merge_index)
    assert all(
        machine.engine.report.classes["a"] == machine.engine.report.classes["b"]
        for machine in machines.values()
    )

    rollback_index = cluster.propose(MGQCommand.rollback("rollback-1", 1))
    cluster.wait_for_commit(rollback_index)
    assert all(
        machine.engine.report.classes["a"] != machine.engine.report.classes["b"]
        for machine in machines.values()
    )
    assert {
        machine.engine.revision for machine in machines.values()
    } == {3}
    assert all(
        machine.engine._commitment == next(iter(machines.values())).engine._commitment
        for machine in machines.values()
    )
    retract_index = cluster.propose(MGQCommand.retract("retract-b", nodes=("b",)))
    cluster.wait_for_commit(retract_index)
    assert all(
        tuple(machine.engine.report.classes) == ("a",)
        for machine in machines.values()
    )


def test_no_majority_means_proposal_stays_uncommitted_then_reconciles():
    cluster, machines = mgq_cluster()
    old_leader = cluster.elect_leader()
    majority = tuple(member for member in MEMBERS if member != old_leader)

    cluster.set_partition((majority, (old_leader,)))
    index = cluster.propose(b"uncommitted", leader_id=old_leader)
    assert cluster.nodes[old_leader].commit_index < index

    cluster.step(10)
    new_leaders = [
        member for member in majority if cluster.nodes[member].role is Role.LEADER
    ]
    assert len(new_leaders) == 1
    new_leader = new_leaders[0]
    assert new_leader != old_leader
    leader_terms = [cluster.nodes[member].current_term for member in cluster.leaders]
    assert len(leader_terms) == len(set(leader_terms))

    command = MGQCommand.append(
        "append-after-partition",
        nodes=("x",),
        observations={"x": {"kind": "constant"}},
        query_fields=("kind",),
    )
    committed_index = cluster.propose(command, leader_id=new_leader)
    for member in majority:
        assert cluster.nodes[member].commit_index >= committed_index
    assert all(
        machine.engine.revision == 0
        for member, machine in machines.items()
        if member == old_leader
    )

    cluster.heal()
    cluster.step(10)
    assert all(node.commit_index >= committed_index for node in cluster.nodes.values())
    assert all(machine.engine.revision == 1 for machine in machines.values())
    assert all(
        machine.engine._commitment == machines[majority[0]].engine._commitment
        for machine in machines.values()
    )


def test_nonleader_rejects_proposals_and_request_ids_are_idempotent():
    cluster, machines = mgq_cluster()
    leader_id = cluster.elect_leader()
    follower = next(member for member in MEMBERS if member != leader_id)
    with pytest.raises(NotLeader):
        cluster.nodes[follower].propose(b"not allowed")

    command = MGQCommand.append(
        "stable-request",
        nodes=("only",),
        observations={"only": {"k": "v"}},
        query_fields=("k",),
    )
    result = machines[leader_id].apply(command)
    assert isinstance(result, MGQCommandResult)
    assert machines[leader_id].apply(command) == result
    different = MGQCommand.append(
        "stable-request",
        nodes=("other",),
        observations={"other": {"k": "v"}},
        query_fields=("k",),
    )
    rejected = machines[leader_id].apply(different)
    assert not rejected.accepted
    assert "reused" in rejected.error


def test_invalid_committed_mgq_command_is_rejected_without_stopping_replay():
    cluster, machines = mgq_cluster()
    cluster.elect_leader()
    invalid = MGQCommand.append("invalid-1", nodes=("x",))
    invalid_index = cluster.propose(invalid)
    cluster.wait_for_commit(invalid_index)
    assert all(
        node.applied_results[-1][1].accepted is False
        for node in cluster.nodes.values()
    )
    assert all(machine.engine.revision == 0 for machine in machines.values())

    valid = MGQCommand.append(
        "valid-after-invalid",
        nodes=("x",),
        observations={"x": {"kind": "ok"}},
        query_fields=("kind",),
    )
    valid_index = cluster.propose(valid)
    cluster.wait_for_commit(valid_index)
    assert all(machine.engine.revision == 1 for machine in machines.values())


def test_command_encoding_is_canonical_and_rejects_bad_envelopes():
    command = MGQCommand.append(
        "canonical-1",
        nodes=("a", "b"),
        local_partitions={"iface": {"b": 0, "a": 0}},
        observations={"b": {"kind": "same"}, "a": {"kind": "same"}},
        query_fields=("kind",),
        causal_edges={("a", "b")},
    )
    permuted = MGQCommand.append(
        "canonical-1",
        nodes=("b", "a"),
        local_partitions={"iface": {"a": 0, "b": 0}},
        observations={"a": {"kind": "same"}, "b": {"kind": "same"}},
        query_fields=("kind",),
        causal_edges={("a", "b")},
    )
    assert command == permuted
    assert MGQCommand.decode(command)["action"] == "append"
    with pytest.raises(ValueError):
        MGQCommand.decode(command + b"\x00")


@pytest.mark.parametrize("member_count", (1, 5))
def test_single_and_five_member_clusters_commit_with_correct_quorums(member_count):
    members = tuple(f"node-{index}" for index in range(member_count))
    machines = {member: MGQStateMachine() for member in members}
    cluster = RaftCluster(
        members,
        apply_commands={member: machine.apply for member, machine in machines.items()},
    )
    cluster.elect_leader()
    command = MGQCommand.append(
        f"append-{member_count}",
        nodes=("committed",),
        observations={"committed": {"k": "v"}},
        query_fields=("k",),
    )
    index = cluster.propose(command)
    cluster.wait_for_commit(index)
    assert all(machine.engine.revision == 1 for machine in machines.values())
