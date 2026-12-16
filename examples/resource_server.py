"""A minimal MCP resource server that accepts wicket's access tokens.

Copy ``WicketTokenVerifier`` into your MCP server. It needs only PyJWT (with cryptography),
httpx2 and the ``mcp`` SDK, not wicket itself. Run this example with:

    WICKET_ISSUER=https://auth.example.com RESOURCE_URL=https://finance.example.com/mcp \\
        uv run uvicorn --app-dir examples resource_server:app --port 8001
"""

from __future__ import annotations

import os
import time
from typing import Any

import httpx2
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings


class WicketTokenVerifier(TokenVerifier):
    """Verifies wicket access tokens locally: RS256 signature against the JWKS, ``typ`` at+jwt,
    ``iss`` equal to the issuer, ``aud`` exactly equal to this server's resource URL, ``exp``."""

    def __init__(
        self,
        issuer: str,
        resource: str,
        *,
        jwks_url: str | None = None,
        http: httpx2.AsyncClient | None = None,
        cache_seconds: int = 300,
        leeway: int = 30,
    ):
        self.issuer = issuer
        self.resource = resource
        self.jwks_url = jwks_url or issuer.rstrip("/") + "/jwks.json"
        self.http = http or httpx2.AsyncClient(timeout=5, follow_redirects=False)
        self.cache_seconds = cache_seconds
        self.leeway = leeway
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at = 0.0

    async def _refresh_keys(self) -> None:
        resp = await self.http.get(self.jwks_url)
        resp.raise_for_status()
        self._keys = {k["kid"]: jwt.PyJWK(k) for k in resp.json()["keys"] if k.get("kid")}
        self._fetched_at = time.monotonic()

    async def _key(self, kid: str) -> jwt.PyJWK | None:
        stale = time.monotonic() - self._fetched_at > self.cache_seconds
        # Refetch when stale, or on an unknown kid (key rotation), at most every 30 seconds.
        if stale or (kid not in self._keys and time.monotonic() - self._fetched_at > 30):
            try:
                await self._refresh_keys()
            except httpx2.HTTPError:
                pass  # keep using the cached keys
        return self._keys.get(kid)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("typ") != "at+jwt":
                return None
            key = await self._key(header.get("kid", ""))
            if key is None:
                return None
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.resource,  # exact match: a token for another resource is refused
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id"]},
            )
        except jwt.PyJWTError:
            return None
        return AccessToken(
            token=token,
            client_id=claims["client_id"],
            scopes=claims.get("scope", "").split(),
            expires_at=claims["exp"],
            resource=self.resource,
            subject=claims["sub"],
            claims=claims,
        )


def build_server(issuer: str, resource: str, verifier: TokenVerifier, required_scopes: list[str] | None = None) -> MCPServer:
    mcp = MCPServer(
        "wicket-example",
        token_verifier=verifier,
        auth=AuthSettings(
            issuer_url=issuer,
            resource_server_url=resource,
            required_scopes=required_scopes,
            validate_token_resource=True,
        ),
    )

    @mcp.tool()
    def whoami() -> dict[str, Any]:
        """Who the access token belongs to."""
        token = get_access_token()
        assert token is not None
        claims = token.claims or {}
        return {"sub": token.subject, "email": claims.get("email"), "client_id": token.client_id, "scopes": token.scopes}

    return mcp


def build_app(issuer: str, resource: str, verifier: TokenVerifier, required_scopes: list[str] | None = None, allowed_hosts: list[str] | None = None):
    host = httpx2.URL(resource).host
    return build_server(issuer, resource, verifier, required_scopes).streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=allowed_hosts or [host]),
    )


if os.environ.get("WICKET_ISSUER") and os.environ.get("RESOURCE_URL"):
    _issuer, _resource = os.environ["WICKET_ISSUER"], os.environ["RESOURCE_URL"]
    app = build_app(_issuer, _resource, WicketTokenVerifier(_issuer, _resource))
