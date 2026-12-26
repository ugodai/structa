"""Fixed-member and client authorization policy for consensus commands."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib


CLIENT_URI_PREFIX = "urn:structa:client:"


class AuthorizationError(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class ClientIdentity:
    principal: str
    certificate_sha256: str


class ClientAuthorization:
    """Allowlist authorization for client certificates.

    The certificate itself must be verified by TLS before this policy is called.
    The digest pins a specific certificate and the URI SAN supplies the principal.
    """

    def __init__(
        self,
        *,
        permitted_actions: dict[str, frozenset[str]],
        permitted_certificates: dict[str, str] | None = None,
    ):
        if not permitted_actions:
            raise ValueError("at least one authorized principal is required")
        self.permitted_actions = {
            principal: frozenset(actions)
            for principal, actions in permitted_actions.items()
            if principal and actions
        }
        self.permitted_certificates = dict(permitted_certificates or {})

    @staticmethod
    def identity_from_certificate(
        cert: dict,
        der_certificate: bytes,
    ) -> ClientIdentity:
        if not isinstance(der_certificate, bytes) or not der_certificate:
            raise AuthorizationError("client certificate is missing")
        identities = [
            value
            for kind, value in cert.get("subjectAltName", ())
            if kind == "URI" and value.startswith(CLIENT_URI_PREFIX)
        ]
        if len(identities) != 1:
            raise AuthorizationError("client certificate must contain exactly one identity URI")
        principal = identities[0][len(CLIENT_URI_PREFIX):]
        if not principal:
            raise AuthorizationError("client certificate principal is empty")
        digest = hashlib.sha256(der_certificate).hexdigest()
        return ClientIdentity(principal, digest)

    def authorize(self, identity: ClientIdentity, action: str) -> None:
        allowed = self.permitted_actions.get(identity.principal)
        if allowed is None or action not in allowed:
            raise AuthorizationError(
                f"principal {identity.principal!r} cannot perform {action!r}"
            )
        pinned = self.permitted_certificates.get(identity.principal)
        if pinned is not None and pinned.lower() != identity.certificate_sha256:
            raise AuthorizationError("client certificate does not match the pinned identity")
