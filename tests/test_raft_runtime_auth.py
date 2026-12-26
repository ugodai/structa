import hashlib

import pytest

from structa import (
    AuthorizationError,
    ClientAuthorization,
    ClientIdentity,
    RaftRuntime,
    RaftRuntimeConfig,
)


class FakeTransport:
    def __init__(self):
        self.sent = []

    def send(self, envelope):
        self.sent.append(envelope)

    def receive(self, timeout=None):
        return None


class FakeNode:
    def __init__(self):
        self.node_id = "n1"
        self.role = type("Role", (), {"value": "leader"})()
        self.leader_id = "n1"

    def propose(self, command):
        return 7

    def take_outbox(self):
        return ()


def test_runtime_config_requires_random_election_range_and_short_heartbeat():
    with pytest.raises(ValueError):
        RaftRuntimeConfig(
            election_timeout_min_ticks=2,
            election_timeout_max_ticks=1,
            heartbeat_ticks=1,
        )
    config = RaftRuntimeConfig(
        election_timeout_min_ticks=5,
        election_timeout_max_ticks=9,
        heartbeat_ticks=2,
        tick_interval_seconds=0.001,
        seed=7,
    )
    runtime = RaftRuntime(FakeNode(), FakeTransport(), config)
    assert 5 <= runtime._election_timeout <= 9


def test_client_authorization_requires_identity_action_and_certificate_pin():
    pin = hashlib.sha256(b"certificate").hexdigest()
    policy = ClientAuthorization(
        permitted_actions={"alice": frozenset({"propose"})},
        permitted_certificates={"alice": pin},
    )
    identity = ClientIdentity("alice", pin)
    policy.authorize(identity, "propose")
    with pytest.raises(AuthorizationError):
        policy.authorize(identity, "admin")
    with pytest.raises(AuthorizationError):
        policy.authorize(ClientIdentity("alice", "wrong"), "propose")

    cert = {
        "subjectAltName": (
            ("URI", "urn:structa:client:alice"),
        )
    }
    decoded = policy.identity_from_certificate(cert, b"certificate")
    assert decoded == identity
    runtime = RaftRuntime(
        FakeNode(),
        FakeTransport(),
        RaftRuntimeConfig(5, 9, 2, tick_interval_seconds=0.001),
        authorization=policy,
    )
    assert runtime.propose(b"command", principal=decoded) == 7
    with pytest.raises(AuthorizationError):
        runtime.propose(b"command")
