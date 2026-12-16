"""End to end: tokens from wicket, checked by a real MCP server (the SDK's MCPServer) through
the verifier in examples/resource_server.py."""

from __future__ import annotations

import sys
from pathlib import Path

from contextlib import asynccontextmanager

import httpx2
import pytest

from conftest import ALICE, BOB, FINANCE, ISSUER, SCRAPE

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "examples"))
from resource_server import WicketTokenVerifier, build_app  # noqa: E402

INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}
HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


@asynccontextmanager
async def resource_server(server):
    """The finance MCP server, fetching wicket's JWKS in-process. (A context manager rather
    than a fixture: the server's lifespan must start and stop in the same task.)"""
    wicket_http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=server.app), base_url=ISSUER)
    verifier = WicketTokenVerifier(ISSUER, FINANCE, http=wicket_http)
    app = build_app(ISSUER, FINANCE, verifier, required_scopes=["finance:read"])
    async with app.router.lifespan_context(app):
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://finance.example.com") as http:
            yield http
    await wicket_http.aclose()


async def call(http, token: str | None, body=INIT):
    headers = dict(HEADERS)
    if token:
        headers["authorization"] = f"Bearer {token}"
    return await http.post("/mcp", json=body, headers=headers)


async def test_protected_resource_metadata(server):
    async with resource_server(server) as rs:
        r = await rs.get("/.well-known/oauth-protected-resource/mcp")
        assert r.status_code == 200
        assert r.json()["resource"] == FINANCE
        assert r.json()["authorization_servers"] == [ISSUER]


async def test_no_token_gets_401_with_metadata_pointer(server):
    async with resource_server(server) as rs:
        r = await call(rs, None)
        assert r.status_code == 401
        assert "resource_metadata=" in r.headers["www-authenticate"]


async def test_valid_token_is_accepted(server):
    async with resource_server(server) as rs:
        tokens = await server.tokens(user=ALICE, resource=FINANCE)
        r = await call(rs, tokens["access_token"])
        assert r.status_code == 200, r.text
        assert r.json()["result"]["serverInfo"]["name"] == "wicket-example"
        r = await call(rs, tokens["access_token"], {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                     "params": {"name": "whoami", "arguments": {}}})
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        text = result["content"][0]["text"]
        assert "alice-sub" in text and "alice@example.com" in text


async def test_refreshed_token_is_accepted(server):
    async with resource_server(server) as rs:
        tokens = await server.tokens(user=ALICE, resource=FINANCE)
        refreshed = (await server.refresh(tokens["refresh_token"])).json()
        assert (await call(rs, refreshed["access_token"])).status_code == 200


async def test_token_for_other_resource_is_refused(server):
    async with resource_server(server) as rs:
        tokens = await server.tokens(user=BOB, resource=SCRAPE)
        r = await call(rs, tokens["access_token"])
        assert r.status_code == 401


async def test_missing_scope_is_refused(server):
    async with resource_server(server) as rs:
        tokens = await server.tokens(user=ALICE, resource=FINANCE, scope="finance:write")
        r = await call(rs, tokens["access_token"])
        assert r.status_code == 403
        assert "insufficient_scope" in r.headers["www-authenticate"]


@pytest.mark.parametrize("mutate", ["garbage", "tamper", "expired", "other-key"])
async def test_bad_tokens_are_refused(server, mutate):
    async with resource_server(server) as rs:
        import time

        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa

        tokens = await server.tokens(user=ALICE, resource=FINANCE)
        good = tokens["access_token"]
        claims = jwt.decode(good, options={"verify_signature": False})
        kid = jwt.get_unverified_header(good)["kid"]
        if mutate == "garbage":
            token = "not-a-jwt"
        elif mutate == "tamper":
            h, p, s = good.split(".")
            token = ".".join([h, p[:-4] + ("AAAA" if p[-4:] != "AAAA" else "BBBB"), s])
        elif mutate == "expired":
            token = server.app.state.keys.sign({**claims, "exp": int(time.time()) - 120})
        else:
            other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            token = jwt.encode(claims, other, algorithm="RS256", headers={"kid": kid, "typ": "at+jwt"})
        assert (await call(rs, token)).status_code == 401
