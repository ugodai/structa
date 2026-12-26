import ipaddress
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from structa import (
    AppendEntries,
    Envelope,
    LogEntry,
    RaftTCPTransport,
    RaftTransportError,
    RequestVote,
    decode_raft_envelope,
    encode_raft_envelope,
)


def test_raft_envelope_canonical_codec_round_trips_messages():
    envelopes = (
        Envelope("n1", "n2", RequestVote(4, "n1", -1, 0)),
        Envelope(
            "n1",
            "n2",
            AppendEntries(4, "n1", -1, 0, (LogEntry(0, 4, b"cmd"),), -1),
        ),
    )
    for envelope in envelopes:
        assert decode_raft_envelope(encode_raft_envelope(envelope)) == envelope
    with pytest.raises(RaftTransportError):
        decode_raft_envelope(encode_raft_envelope(envelopes[0]) + b"x")


def _write_identity(directory, peer_id, ca_key, ca_cert):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, peer_id)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.UniformResourceIdentifier(f"urn:structa:raft:{peer_id}"),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    cert = builder.sign(ca_key, hashes.SHA256())
    cert_path = directory / f"{peer_id}.crt"
    key_path = directory / f"{peer_id}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert, cert_path, key_path


def _tls_contexts(directory, peer_id, ca_path):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(directory / f"{peer_id}.crt", directory / f"{peer_id}.key")
    server.load_verify_locations(cafile=ca_path)
    server.verify_mode = ssl.CERT_REQUIRED

    client = ssl.create_default_context(cafile=ca_path)
    client.load_cert_chain(directory / f"{peer_id}.crt", directory / f"{peer_id}.key")
    return server, client


def test_tcp_transport_requires_mutual_tls_and_matches_certificate_identity(tmp_path):
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "StructA test CA")])
    now = datetime.now(timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    for peer_id in ("n1", "n2", "n3"):
        _write_identity(tmp_path, peer_id, ca_key, ca_cert)

    server_tls, _ = _tls_contexts(tmp_path, "n1", ca_path)
    receiver = RaftTCPTransport(
        "n1",
        {"n1": ("127.0.0.1", 0), "n2": ("127.0.0.1", 1)},
        bind=("127.0.0.1", 0),
        server_tls=server_tls,
        client_tls=ssl.create_default_context(cafile=ca_path),
    )
    address = receiver.start()
    _, client_tls = _tls_contexts(tmp_path, "n2", ca_path)
    sender = RaftTCPTransport(
        "n2",
        {"n1": address, "n2": ("127.0.0.1", 0)},
        bind=("127.0.0.1", 0),
        server_tls=_tls_contexts(tmp_path, "n2", ca_path)[0],
        client_tls=client_tls,
    )
    sender.start()
    envelope = Envelope("n2", "n1", RequestVote(1, "n2", -1, 0))
    try:
        sender.send(envelope)
        assert receiver.receive(timeout=2) == envelope

        _, impostor_tls = _tls_contexts(tmp_path, "n3", ca_path)
        impostor = RaftTCPTransport(
            "n2",
            {"n1": address, "n2": ("127.0.0.1", 0)},
            bind=("127.0.0.1", 0),
            server_tls=_tls_contexts(tmp_path, "n2", ca_path)[0],
            client_tls=impostor_tls,
        )
        impostor.start()
        impostor.send(envelope)
        assert receiver.receive(timeout=0.2) is None
        impostor.close()
    finally:
        sender.close()
        receiver.close()
