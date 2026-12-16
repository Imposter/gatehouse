"""Client records: the SDK's client model with stricter redirect URI matching."""

from __future__ import annotations

from urllib.parse import urlsplit

from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
from pydantic import AnyUrl

from wicket.config import LOOPBACK_HOSTS


def is_loopback_redirect(uri: str) -> bool:
    parts = urlsplit(uri)
    return parts.scheme == "http" and (parts.hostname or "") in {h.strip("[]") for h in LOOPBACK_HOSTS}


def _without_port(uri: str) -> tuple[str, str, str, str]:
    parts = urlsplit(uri)
    return parts.scheme, (parts.hostname or "").lower(), parts.path, parts.query


def redirect_uri_matches(requested: str, registered: str) -> bool:
    """Exact string match. For http loopback URIs, any port is allowed (RFC 8252 §7.3)."""
    if requested == registered:
        return True
    if is_loopback_redirect(requested) and is_loopback_redirect(registered):
        if urlsplit(requested).fragment:
            return False
        return _without_port(requested) == _without_port(registered)
    return False


class WicketClient(OAuthClientInformationFull):
    """``kind`` is ``cimd`` (client_id is a metadata document URL) or ``dcr``."""

    kind: str = "cimd"
    secret_hash: str | None = None

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        registered = [str(u) for u in self.redirect_uris or []]
        if redirect_uri is None:
            # OAuth 2.1 makes redirect_uri required when more than one is registered;
            # we require it always, so the redirect target is never implied.
            raise InvalidRedirectUriError("redirect_uri is required")
        requested = str(redirect_uri)
        if any(redirect_uri_matches(requested, r) for r in registered):
            return redirect_uri
        raise InvalidRedirectUriError("redirect_uri is not registered for this client")

    def validate_scope(self, requested_scope: str | None) -> list[str] | None:
        # Scopes belong to the resource, not the client: they are checked in the provider
        # against the requested resource's configured scopes.
        if requested_scope is None:
            return None
        return [s for s in requested_scope.split(" ") if s]

    @property
    def display_name(self) -> str:
        return self.client_name or (urlsplit(self.client_id).hostname or self.client_id)
