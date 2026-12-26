"""Bounded TCP framing and mutual-TLS identity checks for Raft messages."""
from __future__ import annotations

import logging
import queue
import socket
import socketserver
import ssl
import threading
from typing import Mapping

from ..dag.encoding import CanonicalEncodingError, dec, enc
from ..evidence.transport import (
    DEFAULT_MAX_FRAME_SIZE,
    HEADER_SIZE,
    Frame,
    FrameError,
    MessageKind,
    decode_frame,
    encode_frame,
)
from .raft import (
    AppendEntries,
    AppendResponse,
    Envelope,
    InstallSnapshot,
    LogEntry,
    RaftMessage,
    RequestVote,
    VoteResponse,
)

logger = logging.getLogger(__name__)
RAFT_URI_PREFIX = "urn:structa:raft:"
_MESSAGE_KEYS = {
    "request_vote": {"kind", "term", "candidate_id", "last_log_index", "last_log_term"},
    "vote_response": {"kind", "term", "granted"},
    "append_entries": {
        "kind", "term", "leader_id", "previous_index", "previous_term",
        "entries", "leader_commit",
    },
    "append_response": {
        "kind", "term", "success", "match_index", "conflict_index",
    },
    "install_snapshot": {
        "kind", "term", "leader_id", "last_included_index",
        "last_included_term", "state",
    },
}


class RaftTransportError(RuntimeError):
    pass


def _message_value(message: RaftMessage) -> dict[str, object]:
    if isinstance(message, RequestVote):
        return {
            "kind": "request_vote",
            "term": message.term,
            "candidate_id": message.candidate_id,
            "last_log_index": message.last_log_index,
            "last_log_term": message.last_log_term,
        }
    if isinstance(message, VoteResponse):
        return {
            "kind": "vote_response",
            "term": message.term,
            "granted": message.granted,
        }
    if isinstance(message, AppendEntries):
        return {
            "kind": "append_entries",
            "term": message.term,
            "leader_id": message.leader_id,
            "previous_index": message.previous_index,
            "previous_term": message.previous_term,
            "entries": tuple(
                {"index": entry.index, "term": entry.term, "command": entry.command}
                for entry in message.entries
            ),
            "leader_commit": message.leader_commit,
        }
    if isinstance(message, AppendResponse):
        return {
            "kind": "append_response",
            "term": message.term,
            "success": message.success,
            "match_index": message.match_index,
            "conflict_index": message.conflict_index,
        }
    if isinstance(message, InstallSnapshot):
        return {
            "kind": "install_snapshot",
            "term": message.term,
            "leader_id": message.leader_id,
            "last_included_index": message.last_included_index,
            "last_included_term": message.last_included_term,
            "state": message.state,
        }
    raise TypeError("unsupported Raft message")


def _integer(value: object, field: str, *, minimum: int | None = None) -> int:
    if type(value) is not int or (minimum is not None and value < minimum):
        raise RaftTransportError(f"invalid {field}")
    return value


def _decode_message(value: object) -> RaftMessage:
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        raise RaftTransportError("invalid Raft message")
    kind = value["kind"]
    if kind not in _MESSAGE_KEYS or set(value) != _MESSAGE_KEYS[kind]:
        raise RaftTransportError("invalid Raft message fields")
    term = _integer(value["term"], "term", minimum=0)
    if kind == "request_vote":
        if not isinstance(value["candidate_id"], str) or not value["candidate_id"]:
            raise RaftTransportError("invalid candidate ID")
        return RequestVote(
            term,
            value["candidate_id"],
            _integer(value["last_log_index"], "last log index", minimum=-1),
            _integer(value["last_log_term"], "last log term", minimum=0),
        )
    if kind == "vote_response":
        if type(value["granted"]) is not bool:
            raise RaftTransportError("invalid vote result")
        return VoteResponse(term, value["granted"])
    if kind == "append_entries":
        if not isinstance(value["leader_id"], str) or not value["leader_id"]:
            raise RaftTransportError("invalid leader ID")
        rows = value["entries"]
        if not isinstance(rows, tuple):
            raise RaftTransportError("invalid Raft log entries")
        entries = []
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"index", "term", "command"}:
                raise RaftTransportError("invalid Raft log entry")
            command = row["command"]
            if command is not None and not isinstance(command, bytes):
                raise RaftTransportError("invalid Raft command")
            entries.append(
                LogEntry(
                    _integer(row["index"], "log index", minimum=0),
                    _integer(row["term"], "log entry term", minimum=0),
                    command,
                )
            )
        return AppendEntries(
            term,
            value["leader_id"],
            _integer(value["previous_index"], "previous index", minimum=-1),
            _integer(value["previous_term"], "previous term", minimum=0),
            tuple(entries),
            _integer(value["leader_commit"], "leader commit", minimum=-1),
        )
    if kind == "install_snapshot":
        if not isinstance(value["leader_id"], str) or not value["leader_id"]:
            raise RaftTransportError("invalid snapshot leader ID")
        if not isinstance(value["state"], bytes):
            raise RaftTransportError("invalid snapshot state")
        return InstallSnapshot(
            term,
            value["leader_id"],
            _integer(value["last_included_index"], "snapshot index", minimum=0),
            _integer(value["last_included_term"], "snapshot term", minimum=0),
            value["state"],
        )
    if type(value["success"]) is not bool:
        raise RaftTransportError("invalid append result")
    return AppendResponse(
        term,
        value["success"],
        _integer(value["match_index"], "match index", minimum=-1),
        _integer(value["conflict_index"], "conflict index", minimum=0),
    )


def encode_raft_envelope(envelope: Envelope) -> bytes:
    if (
        not isinstance(envelope.source, str)
        or not envelope.source
        or not isinstance(envelope.target, str)
        or not envelope.target
        or envelope.source == envelope.target
    ):
        raise RaftTransportError("invalid Raft message endpoints")
    payload = enc({
        "version": 1,
        "source": envelope.source,
        "target": envelope.target,
        "message": _message_value(envelope.message),
    })
    return encode_frame(
        Frame(MessageKind.RAFT, payload),
        DEFAULT_MAX_FRAME_SIZE,
    )


def decode_raft_envelope(data: bytes) -> Envelope:
    try:
        frame = decode_frame(data, DEFAULT_MAX_FRAME_SIZE)
        if frame.kind is not MessageKind.RAFT:
            raise RaftTransportError("unexpected transport frame kind")
        value, offset = dec(frame.payload)
        if offset != len(frame.payload) or not isinstance(value, dict):
            raise RaftTransportError("invalid Raft envelope encoding")
        if set(value) != {"version", "source", "target", "message"}:
            raise RaftTransportError("invalid Raft envelope fields")
        if type(value["version"]) is not int or value["version"] != 1:
            raise RaftTransportError("unsupported Raft envelope version")
        source, target = value["source"], value["target"]
        if (
            not isinstance(source, str)
            or not source
            or not isinstance(target, str)
            or not target
            or source == target
        ):
            raise RaftTransportError("invalid Raft message endpoints")
        return Envelope(source, target, _decode_message(value["message"]))
    except (CanonicalEncodingError, FrameError) as error:
        raise RaftTransportError("invalid Raft transport frame") from error


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RaftTransportError("connection closed before complete Raft frame")
        data.extend(chunk)
    return bytes(data)


def _recv_envelope(sock: socket.socket) -> Envelope:
    header = _recv_exact(sock, HEADER_SIZE)
    if header[:8] != b"STRUCTAN":
        raise RaftTransportError("invalid Raft frame magic")
    size = int.from_bytes(header[12:16], "big")
    if size > DEFAULT_MAX_FRAME_SIZE:
        raise RaftTransportError("Raft frame exceeds configured maximum")
    return decode_raft_envelope(header + _recv_exact(sock, size))


def _peer_identity(cert: dict, expected_id: str) -> None:
    identities = {
        value
        for kind, value in cert.get("subjectAltName", ())
        if kind == "URI" and value.startswith(RAFT_URI_PREFIX)
    }
    if identities != {f"{RAFT_URI_PREFIX}{expected_id}"}:
        raise RaftTransportError("TLS certificate does not identify the expected Raft peer")


class RaftTCPTransport:
    """Single-message TCP transport authenticated with mutual TLS.

    The application drives Raft state transitions: receive an envelope, call
    ``node.receive``, then send each value from ``node.take_outbox()``. This
    keeps protocol mutation on the caller's thread and leaves retry timing to
    Raft heartbeats.
    """

    def __init__(
        self,
        node_id: str,
        members: Mapping[str, tuple[str, int]],
        *,
        bind: tuple[str, int],
        server_tls: ssl.SSLContext,
        client_tls: ssl.SSLContext,
        queue_capacity: int = 1024,
        io_timeout: float = 3.0,
    ):
        if node_id not in members or len(members) < 1:
            raise ValueError("node must be in the nonempty fixed membership")
        if any(not member or not host or not 1 <= port <= 65535
               for member, (host, port) in members.items() if member != node_id):
            raise ValueError("each remote member needs a valid host and port")
        if server_tls.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("server TLS context must require client certificates")
        if client_tls.verify_mode != ssl.CERT_REQUIRED or not client_tls.check_hostname:
            raise ValueError("client TLS context must verify certificates and hostnames")
        if queue_capacity < 1 or io_timeout <= 0:
            raise ValueError("queue capacity and I/O timeout must be positive")
        self.node_id = node_id
        self.members = dict(members)
        self.bind = bind
        self.server_tls = server_tls
        self.client_tls = client_tls
        self.io_timeout = io_timeout
        self._incoming: queue.Queue[Envelope] = queue.Queue(queue_capacity)
        self._tls_lock = threading.RLock()
        self._server = None
        self._thread: threading.Thread | None = None

    def replace_tls_contexts(
        self,
        *,
        server_tls: ssl.SSLContext,
        client_tls: ssl.SSLContext,
    ) -> None:
        if server_tls.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("server TLS context must require client certificates")
        if client_tls.verify_mode != ssl.CERT_REQUIRED or not client_tls.check_hostname:
            raise ValueError("client TLS context must verify certificates and hostnames")
        with self._tls_lock:
            self.server_tls = server_tls
            self.client_tls = client_tls

    def start(self) -> tuple[str, int]:
        if self._server is not None:
            raise RaftTransportError("transport is already started")
        owner = self

        class BoundedServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_queue_size = 64

            def __init__(self, address, handler):
                self._worker_slots = threading.BoundedSemaphore(32)
                super().__init__(address, handler)

            def process_request(self, request, client_address):
                if not self._worker_slots.acquire(blocking=False):
                    request.close()
                    return
                try:
                    super().process_request(request, client_address)
                except Exception:
                    self._worker_slots.release()
                    raise

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    self._worker_slots.release()

            def handle_error(self, request, client_address):
                logger.warning(
                    "Rejected Raft transport connection from %r", client_address,
                    exc_info=True,
                )

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                raw_socket = self.request
                raw_socket.settimeout(owner.io_timeout)
                try:
                    with owner._tls_lock:
                        server_tls = owner.server_tls
                    with server_tls.wrap_socket(raw_socket, server_side=True) as peer:
                        envelope = _recv_envelope(peer)
                        if envelope.source not in owner.members or envelope.source == owner.node_id:
                            raise RaftTransportError("unknown Raft message source")
                        if envelope.target != owner.node_id:
                            raise RaftTransportError("Raft message delivered to wrong node")
                        _peer_identity(peer.getpeercert(), envelope.source)
                        owner._incoming.put(envelope, timeout=owner.io_timeout)
                except (OSError, ssl.SSLError, queue.Full, RaftTransportError) as error:
                    logger.warning("Rejected Raft transport message: %s", error)

        self._server = BoundedServer(self.bind, Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"raft-transport-{self.node_id}",
            daemon=True,
        )
        self._thread.start()
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def send(self, envelope: Envelope) -> None:
        if self._server is None:
            raise RaftTransportError("transport is not started")
        if envelope.source != self.node_id or envelope.target not in self.members:
            raise RaftTransportError("message endpoints do not match this transport")
        if envelope.target == self.node_id:
            raise RaftTransportError("cannot send a Raft message to the local node")
        host, port = self.members[envelope.target]
        frame = encode_raft_envelope(envelope)
        try:
            with self._tls_lock:
                client_tls = self.client_tls
            with socket.create_connection((host, port), timeout=self.io_timeout) as raw:
                raw.settimeout(self.io_timeout)
                with client_tls.wrap_socket(raw, server_hostname=host) as peer:
                    _peer_identity(peer.getpeercert(), envelope.target)
                    peer.sendall(frame)
        except (OSError, ssl.SSLError) as error:
            raise RaftTransportError(
                f"could not send Raft message to {envelope.target!r}"
            ) from error

    def receive(self, timeout: float | None = None) -> Envelope | None:
        try:
            return self._incoming.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=self.io_timeout + 1)
            if self._thread.is_alive():
                raise RaftTransportError("transport server did not stop")
        self._server = None
        self._thread = None
