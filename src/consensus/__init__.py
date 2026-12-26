"""Consensus protocol prototypes."""

from .auth import (
    CLIENT_URI_PREFIX,
    AuthorizationError,
    ClientAuthorization,
    ClientIdentity,
)
from .mgq import MGQCommand, MGQCommandResult, MGQStateMachine
from .raft import (
    AppendEntries,
    AppendResponse,
    ConsensusInvariantError,
    Envelope,
    InstallSnapshot,
    LogEntry,
    NotLeader,
    RaftCluster,
    RaftError,
    RaftNode,
    RequestVote,
    Role,
    VoteResponse,
)
from .runtime import RaftRuntime, RaftRuntimeConfig, RuntimeMetrics, RuntimeStatus
from .storage import PersistedRaftState, RaftStorage, SQLiteRaftStorage
from .transport import (
    RaftTCPTransport,
    RaftTransportError,
    decode_raft_envelope,
    encode_raft_envelope,
)

__all__ = [
    "AppendEntries",
    "AppendResponse",
    "ConsensusInvariantError",
    "Envelope",
    "InstallSnapshot",
    "LogEntry",
    "MGQCommand",
    "MGQCommandResult",
    "MGQStateMachine",
    "NotLeader",
    "RaftCluster",
    "RaftError",
    "RaftNode",
    "RaftStorage",
    "RaftTCPTransport",
    "RaftTransportError",
    "RequestVote",
    "Role",
    "SQLiteRaftStorage",
    "PersistedRaftState",
    "VoteResponse",
    "decode_raft_envelope",
    "encode_raft_envelope",
    "AuthorizationError",
    "CLIENT_URI_PREFIX",
    "ClientAuthorization",
    "ClientIdentity",
    "RaftRuntime",
    "RaftRuntimeConfig",
    "RuntimeMetrics",
    "RuntimeStatus",
]
