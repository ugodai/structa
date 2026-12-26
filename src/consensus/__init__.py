"""Consensus protocol prototypes."""

from .raft import (
    AppendEntries,
    AppendResponse,
    ConsensusInvariantError,
    Envelope,
    LogEntry,
    NotLeader,
    RaftCluster,
    RaftError,
    RaftNode,
    RequestVote,
    Role,
    VoteResponse,
)
from .mgq import MGQCommand, MGQCommandResult, MGQStateMachine

__all__ = [
    "AppendEntries",
    "AppendResponse",
    "ConsensusInvariantError",
    "Envelope",
    "LogEntry",
    "MGQCommand",
    "MGQCommandResult",
    "MGQStateMachine",
    "NotLeader",
    "RaftCluster",
    "RaftError",
    "RaftNode",
    "RequestVote",
    "Role",
    "VoteResponse",
]
