"""Canonical Raft commands and deterministic MGQ state-machine application."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Hashable, Iterable, Mapping

from ..dag.encoding import CanonicalEncodingError, dec, enc
from ..quotient.incremental_quotient import IncrementalMGQ

COMMAND_MAGIC = b"STRUCTA-MGQ-COMMAND\0"
COMMAND_VERSION = 1


@dataclass(frozen=True, slots=True)
class MGQCommandResult:
    request_id: str
    revision: int
    commitment: str
    feasible: bool
    accepted: bool = True
    error: str | None = None


def _sorted_rows(rows: Iterable[list[Any]]) -> tuple[list[Any], ...]:
    return tuple(sorted((list(row) for row in rows), key=enc))


def _sorted_values(values: Iterable[Any]) -> tuple[Any, ...]:
    return tuple(sorted(values, key=enc))


def _partition_rows(partitions: Mapping[str, Mapping[Hashable, Hashable]]):
    return _sorted_rows(
        [name, node, label]
        for name, mapping in partitions.items()
        for node, label in mapping.items()
    )


def _operation_rows(tables: Mapping[str, Mapping[tuple[Hashable, Hashable], Any]]):
    return _sorted_rows(
        [name, pair[0], pair[1], result]
        for name, table in tables.items()
        for pair, result in table.items()
    )


def _edge_rows(edges: Iterable[tuple[Hashable, Hashable]]):
    return _sorted_rows([left, right] for left, right in edges)


class MGQCommand:
    """Construct canonical, replayable MGQ revision commands.

    All values must be in StructA's canonical encoding domain. Commands are
    deterministic data, never Python callables or pickles.
    """

    @staticmethod
    def _encode(request_id: str, action: str, fields: Mapping[str, Any]) -> bytes:
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("request_id must be a nonempty string")
        command = {
            "action": action,
            "request_id": request_id,
            "version": COMMAND_VERSION,
            **fields,
        }
        return COMMAND_MAGIC + enc(command)

    @classmethod
    def append(
        cls,
        request_id: str,
        *,
        nodes: Iterable[Hashable],
        local_partitions: Mapping[str, Mapping[Hashable, Hashable]] | None = None,
        operation_tables: Mapping[
            str, Mapping[tuple[Hashable, Hashable], Hashable | None]
        ]
        | None = None,
        observations: Mapping[Hashable, Mapping[str, Any]] | None = None,
        query_fields: Iterable[str] | None = None,
        causal_edges: Iterable[tuple[Hashable, Hashable]] = (),
    ) -> bytes:
        return cls._encode(
            request_id,
            "append",
            {
                "nodes": _sorted_values(nodes),
                "partitions": _partition_rows(local_partitions or {}),
                "operations": _operation_rows(operation_tables or {}),
                "observations": _sorted_rows(
                    [node, dict(values)] for node, values in (observations or {}).items()
                ),
                "query_fields": None if query_fields is None else tuple(query_fields),
                "edges": _edge_rows(set(causal_edges)),
            },
        )

    @classmethod
    def merge(
        cls,
        request_id: str,
        *groups: Iterable[Hashable],
        name: str = "consensus_merge",
    ) -> bytes:
        normalized_groups = tuple(
            _sorted_values(dict.fromkeys(group)) for group in groups
        )
        members = [node for group in normalized_groups for node in group]
        if any(len(group) < 2 for group in normalized_groups):
            raise ValueError("each merge group must contain at least two nodes")
        if len(set(members)) != len(members):
            raise ValueError("merge groups must be disjoint")
        if not isinstance(name, str) or not name:
            raise ValueError("merge partition name must be nonempty")
        return cls._encode(
            request_id,
            "merge",
            {
                "groups": tuple(sorted(normalized_groups, key=enc)),
                "name": name,
            },
        )

    @classmethod
    def rollback(cls, request_id: str, revision: int) -> bytes:
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            raise ValueError("revision must be a nonnegative integer")
        return cls._encode(request_id, "rollback", {"revision": revision})

    @classmethod
    def retract(
        cls,
        request_id: str,
        *,
        nodes: Iterable[Hashable] = (),
        local_partitions: Mapping[str, Iterable[Hashable]] | None = None,
        operation_rows: Mapping[str, Iterable[tuple[Hashable, Hashable]]] | None = None,
        observations: Iterable[Hashable] = (),
        causal_edges: Iterable[tuple[Hashable, Hashable]] = (),
    ) -> bytes:
        partition_rows = _sorted_rows(
            [name, node]
            for name, values in (local_partitions or {}).items()
            for node in dict.fromkeys(values)
        )
        operation_rows_encoded = _sorted_rows(
            [name, pair[0], pair[1]]
            for name, pairs in (operation_rows or {}).items()
            for pair in dict.fromkeys(pairs)
        )
        return cls._encode(
            request_id,
            "retract",
            {
                "nodes": _sorted_values(dict.fromkeys(nodes)),
                "partitions": partition_rows,
                "operations": operation_rows_encoded,
                "observations": _sorted_values(dict.fromkeys(observations)),
                "edges": _edge_rows(set(causal_edges)),
            },
        )

    @staticmethod
    def decode(data: bytes) -> dict[str, Any]:
        if not isinstance(data, bytes) or not data.startswith(COMMAND_MAGIC):
            raise CanonicalEncodingError("invalid MGQ command magic")
        value, offset = dec(data, len(COMMAND_MAGIC))
        if offset != len(data) or not isinstance(value, dict):
            raise CanonicalEncodingError("invalid MGQ command encoding")
        if COMMAND_MAGIC + enc(value) != data:
            raise CanonicalEncodingError("MGQ command is not canonical")
        if value.get("version") != COMMAND_VERSION:
            raise CanonicalEncodingError("unsupported MGQ command version")
        if type(value.get("version")) is not int:
            raise CanonicalEncodingError("invalid MGQ command version")
        if not isinstance(value.get("request_id"), str) or not value["request_id"]:
            raise CanonicalEncodingError("invalid MGQ command request_id")
        action = value.get("action")
        if not isinstance(action, str) or action not in {
            "append", "merge", "rollback", "retract"
        }:
            raise CanonicalEncodingError("unknown MGQ command action")
        schemas = {
            "append": {
                "action", "request_id", "version", "nodes", "partitions",
                "operations", "observations", "query_fields", "edges",
            },
            "merge": {"action", "request_id", "version", "groups", "name"},
            "rollback": {"action", "request_id", "version", "revision"},
            "retract": {
                "action", "request_id", "version", "nodes", "partitions",
                "operations", "observations", "edges",
            },
        }
        if set(value) != schemas[action]:
            raise CanonicalEncodingError("MGQ command fields do not match its action")
        if action == "rollback" and (
            type(value["revision"]) is not int or value["revision"] < 0
        ):
            raise CanonicalEncodingError("invalid rollback revision")
        if action == "merge" and (
            not isinstance(value["name"], str)
            or not isinstance(value["groups"], tuple)
            or any(not isinstance(group, tuple) for group in value["groups"])
        ):
            raise CanonicalEncodingError("invalid merge command")
        if action in {"append", "retract"}:
            list_fields = (
                "nodes", "partitions", "operations", "observations", "edges"
            )
            if any(not isinstance(value[field], tuple) for field in list_fields):
                raise CanonicalEncodingError("MGQ command rows must be sequences")
        if action == "append" and value["query_fields"] is not None and (
            not isinstance(value["query_fields"], tuple)
            or any(not isinstance(field, str) for field in value["query_fields"])
        ):
            raise CanonicalEncodingError("invalid query_fields")
        return value


def _partition_maps(rows):
    result: dict[str, dict[Hashable, Hashable]] = {}
    for row in rows:
        if not isinstance(row, tuple) or len(row) != 3:
            raise CanonicalEncodingError("invalid partition command row")
        name, node, label = row
        mapping = result.setdefault(name, {})
        if node in mapping:
            raise CanonicalEncodingError("duplicate partition command entry")
        mapping[node] = label
    return result


def _operation_maps(rows, *, include_result: bool):
    result: dict[str, dict[tuple[Hashable, Hashable], Any]] = {}
    expected_len = 4 if include_result else 3
    for row in rows:
        if not isinstance(row, tuple) or len(row) != expected_len:
            raise CanonicalEncodingError("invalid operation command row")
        name, left, right = row[:3]
        table = result.setdefault(name, {})
        pair = (left, right)
        if pair in table:
            raise CanonicalEncodingError("duplicate operation command row")
        table[pair] = row[3] if include_result else None
    return result


def _edge_set(rows):
    edges = set()
    for row in rows:
        if not isinstance(row, tuple) or len(row) != 2:
            raise CanonicalEncodingError("invalid causal-edge command row")
        edge = (row[0], row[1])
        if edge in edges:
            raise CanonicalEncodingError("duplicate causal-edge command row")
        edges.add(edge)
    return edges


class MGQStateMachine:
    """Apply committed MGQ commands exactly once per request ID on one replica."""

    def __init__(self, engine: IncrementalMGQ | None = None):
        self.engine = engine or IncrementalMGQ()
        self._requests: dict[str, tuple[bytes, MGQCommandResult]] = {}

    def apply(self, command: bytes) -> MGQCommandResult:
        if not isinstance(command, bytes):
            raise TypeError("MGQ state machine accepts bytes only")
        try:
            decoded = MGQCommand.decode(command)
        except CanonicalEncodingError as error:
            request_id = "invalid-" + hashlib.sha256(command).hexdigest()
            return self._rejected(request_id, str(error))
        request_id = decoded["request_id"]
        previous = self._requests.get(request_id)
        if previous is not None:
            if previous[0] != command:
                return self._rejected(
                    request_id, "request_id was reused for a different MGQ command"
                )
            return previous[1]

        action = decoded["action"]
        try:
            if action == "append":
                observations = {}
                for row in decoded["observations"]:
                    if not isinstance(row, tuple) or len(row) != 2 or row[0] in observations:
                        raise CanonicalEncodingError("invalid observation command row")
                    if not isinstance(row[1], dict):
                        raise CanonicalEncodingError("observation command value must be a map")
                    observations[row[0]] = row[1]
                query_fields = decoded["query_fields"]
                if query_fields is not None and not isinstance(query_fields, tuple):
                    raise CanonicalEncodingError("query_fields must be a list of strings")
                update = self.engine.apply(
                    nodes=decoded["nodes"],
                    local_partitions=_partition_maps(decoded["partitions"]),
                    operation_tables=_operation_maps(
                        decoded["operations"], include_result=True
                    ),
                    observations=observations,
                    query_fields=query_fields,
                    causal_edges=_edge_set(decoded["edges"]),
                )
            elif action == "merge":
                groups = decoded["groups"]
                if not isinstance(groups, tuple) or any(
                    not isinstance(group, tuple) for group in groups
                ):
                    raise CanonicalEncodingError("merge groups must be sequences")
                update = self.engine.merge_nodes(*groups, name=decoded["name"])
            elif action == "rollback":
                update = self.engine.rollback_to(decoded["revision"])
            else:
                partition_entries: dict[str, list[Hashable]] = {}
                for row in decoded["partitions"]:
                    if not isinstance(row, tuple) or len(row) != 2:
                        raise CanonicalEncodingError("invalid partition retraction row")
                    partition_entries.setdefault(row[0], []).append(row[1])
                operation_entries: dict[str, list[tuple[Hashable, Hashable]]] = {}
                for name, rows in _operation_maps(
                    decoded["operations"], include_result=False
                ).items():
                    operation_entries[name] = list(rows)
                update = self.engine.retract(
                    nodes=decoded["nodes"],
                    local_partitions=partition_entries,
                    operation_tables=operation_entries,
                    observations=decoded["observations"],
                    causal_edges=_edge_set(decoded["edges"]),
                )
        except (ValueError, TypeError, KeyError) as error:
            result = self._rejected(request_id, str(error))
            self._requests[request_id] = (command, result)
            return result

        result = MGQCommandResult(
            request_id,
            update.revision,
            update.commitment,
            bool(update.report is None or update.report.feasible),
        )
        self._requests[request_id] = (command, result)
        return result

    def _rejected(self, request_id: str, error: str) -> MGQCommandResult:
        return MGQCommandResult(
            request_id,
            self.engine.revision,
            self.engine._commitment or "",
            False,
            False,
            error,
        )
