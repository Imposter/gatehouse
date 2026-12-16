"""Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document).

The client_id is an https URL; its metadata document is fetched from it. That fetch is an
SSRF risk, so it is only made to allowlisted hosts, over https on the default port, with no
redirects, a size cap and a timeout, and the host must not resolve to a private address.
Results are cached in the database; failures are cached in memory for a short time.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import httpx2

from wicket.clients import WicketClient, is_loopback_redirect
from wicket.config import Settings
from wicket.db import CimdCache, Database, now

log = logging.getLogger("wicket.cimd")

Resolver = Callable[[str], Awaitable[list[str]]]


class CimdError(Exception):
    """The client_id or its metadata document was refused. The message is safe to log."""


async def default_resolver(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def looks_like_cimd(client_id: str) -> bool:
    return client_id.startswith("https://")


def _max_age(cache_control: str | None) -> int | None:
    if not cache_control:
        return None
    if re.search(r"\b(no-store|no-cache)\b", cache_control):
        return 0
    m = re.search(r"\bmax-age=(\d+)", cache_control)
    return int(m.group(1)) if m else None


class CimdFetcher:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        transport: httpx2.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
    ):
        self.settings = settings
        self.db = db
        self.transport = transport
        self.resolver = resolver or default_resolver
        self._negative: dict[str, tuple[float, str]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def check_client_id_url(self, client_id: str) -> str:
        """Validate the client_id URL itself; return its host."""
        if len(client_id) > 2048:
            raise CimdError("client_id is too long")
        parts = urlsplit(client_id)
        if parts.scheme != "https":
            raise CimdError("client_id must be an https URL")
        if parts.username or parts.password or parts.fragment or parts.query:
            raise CimdError("client_id must not contain userinfo, a query or a fragment")
        if parts.port not in (None, 443):
            raise CimdError("client_id must use the default https port")
        if not parts.path or parts.path == "/" or "/." in parts.path:
            raise CimdError("client_id must have a path, without dot segments")
        host = (parts.hostname or "").lower()
        if host not in self.settings.cimd_allowed_hosts:
            raise CimdError(f"client_id host {host!r} is not allowlisted")
        return host

    async def get(self, client_id: str) -> WicketClient:
        host = self.check_client_id_url(client_id)
        neg = self._negative.get(client_id)
        if neg and neg[0] > time.monotonic():
            raise CimdError(neg[1])

        with self.db.session() as s:
            row = s.get(CimdCache, client_id)
            if row and row.expires_at > now():
                return self._to_client(client_id, host, row.document)

        lock = self._locks.setdefault(client_id, asyncio.Lock())
        async with lock:
            with self.db.session() as s:
                row = s.get(CimdCache, client_id)
                if row and row.expires_at > now():
                    return self._to_client(client_id, host, row.document)
            try:
                document, ttl = await self._fetch(client_id, host)
                client = self._to_client(client_id, host, document)
            except CimdError as e:
                self._negative[client_id] = (time.monotonic() + self.settings.cimd_negative_cache_ttl, str(e))
                raise
            with self.db.session() as s:
                s.merge(CimdCache(client_id=client_id, document=document, fetched_at=now(), expires_at=now() + ttl))
            return client

    async def _fetch(self, url: str, host: str) -> tuple[dict[str, Any], int]:
        try:
            addresses = await self.resolver(host)
        except OSError as e:
            raise CimdError(f"cannot resolve {host}") from e
        for addr in addresses:
            ip = ipaddress.ip_address(addr.split("%")[0])
            if not ip.is_global:
                raise CimdError(f"{host} resolves to a non-public address")

        limit = self.settings.cimd_max_bytes
        try:
            async with httpx2.AsyncClient(
                transport=self.transport,
                follow_redirects=False,
                timeout=self.settings.cimd_timeout,
                trust_env=False,
                headers={"Accept": "application/json", "User-Agent": "wicket-oauth-server"},
            ) as http:
                async with http.stream("GET", url) as resp:
                    if resp.status_code != 200:
                        raise CimdError(f"metadata document fetch returned HTTP {resp.status_code}")
                    ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                    if ctype != "application/json" and not ctype.endswith("+json"):
                        raise CimdError("metadata document is not served as JSON")
                    declared = resp.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > limit:
                        raise CimdError("metadata document is too large")
                    body = bytearray()
                    async for chunk in resp.aiter_bytes():
                        body.extend(chunk)
                        if len(body) > limit:
                            raise CimdError("metadata document is too large")
                    cache_control = resp.headers.get("cache-control")
        except httpx2.HTTPError as e:
            raise CimdError(f"metadata document fetch failed ({type(e).__name__})") from e

        try:
            document = json.loads(bytes(body))
        except ValueError as e:
            raise CimdError("metadata document is not valid JSON") from e
        if not isinstance(document, dict):
            raise CimdError("metadata document must be a JSON object")

        max_age = _max_age(cache_control)
        ttl = self.settings.cimd_cache_max_ttl if max_age is None else max_age
        ttl = max(self.settings.cimd_cache_min_ttl, min(ttl, self.settings.cimd_cache_max_ttl))
        return document, ttl

    def _to_client(self, client_id: str, host: str, doc: dict[str, Any]) -> WicketClient:
        if doc.get("client_id") != client_id:
            raise CimdError("metadata document client_id does not match its URL")
        if not isinstance(doc.get("client_name"), str) or not doc["client_name"].strip():
            raise CimdError("metadata document has no client_name")
        for forbidden in ("client_secret", "client_secret_expires_at"):
            if forbidden in doc:
                raise CimdError(f"metadata document must not contain {forbidden}")
        method = doc.get("token_endpoint_auth_method", "none")
        if method != "none":
            raise CimdError("only public clients (token_endpoint_auth_method 'none') are supported")
        grant_types = doc.get("grant_types", ["authorization_code"])
        if not isinstance(grant_types, list) or "authorization_code" not in grant_types:
            raise CimdError("grant_types must include authorization_code")
        if set(grant_types) - {"authorization_code", "refresh_token"}:
            raise CimdError("unsupported grant_types in metadata document")
        response_types = doc.get("response_types", ["code"])
        if response_types != ["code"]:
            raise CimdError("response_types must be ['code']")

        redirect_uris = doc.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            raise CimdError("metadata document has no redirect_uris")
        allowed_https = {host, *self.settings.cimd_redirect_hosts}
        for uri in redirect_uris:
            if not isinstance(uri, str):
                raise CimdError("redirect_uris must be strings")
            parts = urlsplit(uri)
            if parts.fragment:
                raise CimdError("redirect URIs must not have a fragment")
            if is_loopback_redirect(uri):
                if not self.settings.cimd_allow_loopback_redirects:
                    raise CimdError("loopback redirect URIs are not allowed")
            elif parts.scheme != "https" or (parts.hostname or "").lower() not in allowed_https:
                raise CimdError(f"redirect URI host {parts.hostname!r} is not allowed for this client")

        try:
            return WicketClient(
                client_id=client_id,
                client_name=doc["client_name"],
                client_uri=doc.get("client_uri"),
                logo_uri=doc.get("logo_uri"),
                redirect_uris=redirect_uris,
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method="none",
                kind="cimd",
            )
        except ValueError as e:
            raise CimdError("metadata document has invalid fields") from e
