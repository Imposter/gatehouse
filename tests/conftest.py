from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from wicket.app import create_app
from wicket.config import Settings

ISSUER = "https://auth.example.com"
IDP = "https://idp.test"
FINANCE = "https://finance.example.com/mcp"
SCRAPE = "https://scrape.example.com/mcp"

CLAUDE_AI_ID = "https://claude.ai/oauth/mcp-client-metadata.json"
CLAUDE_AI_REDIRECT = "https://claude.ai/api/mcp/auth_callback"
CLI_ID = "https://tools.example.org/claude-code.json"
CLI_REDIRECT = "http://localhost/callback"

ALICE = {"sub": "alice-sub", "email": "alice@example.com", "email_verified": True, "name": "Alice"}
BOB = {"sub": "bob-sub", "email": "bob@example.com", "email_verified": True, "name": "Bob"}
MALLORY = {"sub": "mallory-sub", "email": "mallory@example.com", "email_verified": True}


# ---- fake upstream OIDC provider -----------------------------------------------------------


class FakeIdP:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.codes: dict[str, dict[str, Any]] = {}
        self.token_requests = 0
        self.app = Starlette(
            routes=[
                Route("/.well-known/openid-configuration", self.discovery),
                Route("/jwks", self.jwks),
                Route("/token", self.token, methods=["POST"]),
            ]
        )

    async def discovery(self, request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": IDP,
                "authorization_endpoint": f"{IDP}/authorize",
                "token_endpoint": f"{IDP}/token",
                "jwks_uri": f"{IDP}/jwks",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
            }
        )

    async def jwks(self, request: Request) -> JSONResponse:
        jwk = RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        jwk.update({"kid": "idp-1", "alg": "RS256", "use": "sig"})
        return JSONResponse({"keys": [jwk]})

    def login(self, authorize_url: str, user: dict[str, Any]) -> dict[str, str]:
        """Simulate the user signing in at the IdP. Returns the callback query parameters."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        assert authorize_url.startswith(f"{IDP}/authorize")
        assert q["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"user": user, "nonce": q.get("nonce"), "client_id": q["client_id"], "challenge": q["code_challenge"]}
        return {"code": code, "state": q["state"]}

    async def token(self, request: Request) -> JSONResponse:
        self.token_requests += 1
        form = await request.form()
        data = self.codes.pop(str(form["code"]), None)
        if data is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        verifier = str(form["code_verifier"])
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        assert challenge == data["challenge"]
        t = int(time.time())
        claims = {"iss": IDP, "aud": data["client_id"], "iat": t, "exp": t + 300, "nonce": data["nonce"], **data["user"]}
        id_token = jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "idp-1"})
        return JSONResponse({"access_token": "upstream-at", "token_type": "Bearer", "expires_in": 300, "id_token": id_token})


# ---- client metadata documents --------------------------------------------------------------


def cimd_doc(client_id: str, redirect_uris: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "client_id": client_id,
        "client_name": "Test client",
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        **extra,
    }


@dataclass
class CimdHosts:
    """Serves metadata documents to the CIMD fetcher and records every fetch."""

    docs: dict[str, httpx2.Response] = field(default_factory=dict)
    fetched: list[str] = field(default_factory=list)
    addresses: dict[str, list[str]] = field(default_factory=dict)

    def add(self, url: str, body: Any, status: int = 200, headers: dict[str, str] | None = None) -> None:
        content = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.docs[url] = httpx2.Response(status, content=content, headers={"content-type": "application/json", **(headers or {})})

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        self.fetched.append(url)
        resp = self.docs.get(url)
        return resp if resp is not None else httpx2.Response(404)

    async def resolve(self, host: str) -> list[str]:
        return self.addresses.get(host, ["93.184.216.34"])


# ---- fixtures -----------------------------------------------------------------------------


def base_settings(tmp_path: Any, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "issuer": ISSUER,
        "secret_key": "test-session-secret",
        "database_url": f"sqlite:///{tmp_path}/wicket.db",
        "data_dir": tmp_path,
        "upstream_issuer": IDP,
        "upstream_client_id": "wicket-at-idp",
        "upstream_client_secret": "idp-secret",
        "resources": [
            {"url": FINANCE, "name": "Cairn", "scopes": ["finance:read", "finance:write"], "allowed_emails": ["Alice@Example.com"]},
            {"url": SCRAPE, "allowed_subjects": ["bob-sub", "alice-sub"]},
        ],
        "cimd_allowed_hosts": ["claude.ai", "tools.example.org"],
        "consent_skip_client_hosts": ["claude.ai"],
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def idp() -> FakeIdP:
    return FakeIdP()


@pytest.fixture
def hosts() -> CimdHosts:
    h = CimdHosts()
    h.add(CLAUDE_AI_ID, cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT], client_name="Claude"))
    h.add(CLI_ID, cimd_doc(CLI_ID, [CLI_REDIRECT, "http://127.0.0.1/callback"], client_name="Claude Code"))
    return h


@pytest.fixture
def make_server(tmp_path: Any, idp: FakeIdP, hosts: CimdHosts):
    def make(**overrides: Any) -> Server:
        settings = base_settings(tmp_path, **overrides)
        app = create_app(
            settings,
            upstream_transport=httpx2.ASGITransport(app=idp.app),
            cimd_transport=httpx2.MockTransport(hosts.handler),
            cimd_resolver=hosts.resolve,
        )
        http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER, follow_redirects=False)
        return Server(app=app, http=http, idp=idp, hosts=hosts, settings=settings)

    return make


@pytest.fixture
async def server(make_server):
    s = make_server()
    yield s
    await s.http.aclose()


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


@dataclass
class Server:
    app: Any
    http: httpx2.AsyncClient
    idp: FakeIdP
    hosts: CimdHosts
    settings: Settings

    async def authorize(self, client_id: str = CLI_ID, redirect_uri: str = "http://localhost:53121/callback", **params: Any) -> tuple[httpx2.Response, str]:
        verifier, challenge = pkce()
        q = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st-123",
            "resource": FINANCE,
        }
        q.update(params)
        q = {k: v for k, v in q.items() if v is not None}
        return await self.http.get("/authorize", params=q), verifier

    async def login(self, resp: httpx2.Response, user: dict[str, Any]) -> httpx2.Response:
        """Follow /authorize -> /login -> IdP -> /callback. Returns the /callback response."""
        assert resp.status_code == 302, resp.text
        login = await self.http.get(resp.headers["location"])
        assert login.status_code == 302, login.text
        params = self.idp.login(login.headers["location"], user)
        return await self.http.get("/callback", params=params)

    async def consent(self, decision: str = "allow") -> httpx2.Response:
        page = await self.http.get("/consent")
        assert page.status_code == 200, page.text
        csrf = page.text.split('name="csrf" value="')[1].split('"')[0]
        return await self.http.post("/consent", data={"csrf": csrf, "decision": decision})

    async def get_code(self, user: dict[str, Any] = ALICE, client_id: str = CLI_ID, redirect_uri: str = "http://localhost:53121/callback", **params: Any) -> tuple[str, str, str]:
        """Run the browser part of the flow. Returns (code, verifier, redirect_uri)."""
        resp, verifier = await self.authorize(client_id=client_id, redirect_uri=redirect_uri, **params)
        cb = await self.login(resp, user)
        assert cb.status_code == 303, cb.text
        if cb.headers["location"].endswith("/consent"):
            cb = await self.consent()
        loc = cb.headers["location"]
        assert loc.startswith(redirect_uri.split("?")[0]), loc
        q = query(loc)
        assert q["iss"] == ISSUER and q["state"] == "st-123", q
        return q["code"], verifier, redirect_uri

    async def token(self, **form: Any) -> httpx2.Response:
        return await self.http.post("/token", data={k: v for k, v in form.items() if v is not None})

    async def tokens(self, user: dict[str, Any] = ALICE, client_id: str = CLI_ID, resource: str = FINANCE, **params: Any) -> dict[str, Any]:
        code, verifier, redirect_uri = await self.get_code(user=user, client_id=client_id, resource=resource, **params)
        redirect = params.get("redirect_uri", redirect_uri)
        resp = await self.token(
            grant_type="authorization_code", code=code, code_verifier=verifier,
            redirect_uri=redirect, client_id=client_id, resource=resource,
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    async def refresh(self, refresh_token: str, client_id: str = CLI_ID, **extra: Any) -> httpx2.Response:
        return await self.token(grant_type="refresh_token", refresh_token=refresh_token, client_id=client_id, **extra)

    def jwks(self) -> dict[str, Any]:
        return self.app.state.keys.jwks()
