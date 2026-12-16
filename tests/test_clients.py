"""CIMD fetching (allowlist, SSRF guards, validation, caching), redirect URIs, resources, DCR."""

from __future__ import annotations

import pytest

from conftest import CLAUDE_AI_ID, CLAUDE_AI_REDIRECT, CLI_ID, FINANCE, ISSUER, cimd_doc, query


async def refused(server, client_id: str, redirect_uri: str = "https://claude.ai/api/mcp/auth_callback"):
    resp, _ = await server.authorize(client_id=client_id, redirect_uri=redirect_uri)
    assert resp.status_code == 400, resp.headers
    assert resp.json()["error"] == "invalid_request"
    assert "location" not in resp.headers
    return resp


@pytest.mark.parametrize(
    "client_id",
    [
        "https://evil.example/client.json",  # host not allowlisted
        "https://claude.ai.evil.example/client.json",  # suffix trick
        "http://claude.ai/client.json",  # not https (and not a URL client_id at all)
        "https://claude.ai:8443/client.json",  # non-default port
        "https://user@claude.ai/client.json",  # userinfo
        "https://claude.ai/client.json?x=1",  # query
        "https://claude.ai/",  # no path
        "https://claude.ai/a/../../internal",  # dot segments
        "https://127.0.0.1/client.json",
        "https://169.254.169.254/latest/meta-data",
    ],
)
async def test_cimd_url_refused_without_fetch(server, client_id):
    await refused(server, client_id)
    assert server.hosts.fetched == []


async def test_cimd_private_address_refused(server, hosts):
    hosts.addresses["claude.ai"] = ["10.0.0.5"]
    await refused(server, CLAUDE_AI_ID)
    assert hosts.fetched == []


@pytest.mark.parametrize("addr", ["127.0.0.1", "::1", "169.254.169.254", "fd00::1", "192.168.1.1"])
async def test_cimd_any_private_address_refused(server, hosts, addr):
    hosts.addresses["claude.ai"] = ["93.184.216.34", addr]
    await refused(server, CLAUDE_AI_ID)
    assert hosts.fetched == []


async def test_cimd_redirect_not_followed(server, hosts):
    hosts.add(CLAUDE_AI_ID, b"", status=302, headers={"location": "http://169.254.169.254/"})
    await refused(server, CLAUDE_AI_ID)
    assert hosts.fetched == [CLAUDE_AI_ID]


async def test_cimd_too_large(make_server, hosts):
    doc = cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT], padding="x" * 20_000)
    hosts.add(CLAUDE_AI_ID, doc)
    await refused(make_server(), CLAUDE_AI_ID)


async def test_cimd_too_large_without_content_length(make_server, hosts):
    import httpx2

    async def body():
        for _ in range(100):
            yield b"x" * 1024

    hosts.docs[CLAUDE_AI_ID] = httpx2.Response(200, content=body(), headers={"content-type": "application/json"})
    await refused(make_server(cimd_max_bytes=4096), CLAUDE_AI_ID)


async def test_cimd_timeout(make_server, hosts):
    import httpx2

    def slow(request):
        raise httpx2.ReadTimeout("timed out", request=request)

    hosts.handler = slow  # type: ignore[method-assign]
    s = make_server()
    await refused(s, CLAUDE_AI_ID)


@pytest.mark.parametrize(
    "doc",
    [
        cimd_doc("https://claude.ai/other.json", [CLAUDE_AI_REDIRECT]),  # client_id mismatch
        cimd_doc(CLAUDE_AI_ID, ["https://evil.example/cb"]),  # redirect host not allowed
        cimd_doc(CLAUDE_AI_ID, ["http://claude.ai/cb"]),  # http, not loopback
        cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT], client_secret="s"),
        cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT], token_endpoint_auth_method="client_secret_basic"),
        cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT], grant_types=["client_credentials"]),
        cimd_doc(CLAUDE_AI_ID, []),
        {"client_id": CLAUDE_AI_ID, "redirect_uris": [CLAUDE_AI_REDIRECT]},  # no client_name
        [CLAUDE_AI_ID],
        b"not json",
    ],
)
async def test_cimd_document_refused(make_server, hosts, doc):
    hosts.add(CLAUDE_AI_ID, doc)
    await refused(make_server(), CLAUDE_AI_ID)


async def test_cimd_wrong_content_type(make_server, hosts):
    hosts.add(CLAUDE_AI_ID, cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT]), headers={"content-type": "text/html"})
    await refused(make_server(), CLAUDE_AI_ID)


async def test_cimd_cached(server, hosts):
    for _ in range(3):
        resp, _ = await server.authorize(client_id=CLAUDE_AI_ID, redirect_uri=CLAUDE_AI_REDIRECT)
        assert resp.status_code == 302
    assert hosts.fetched == [CLAUDE_AI_ID]


async def test_cimd_failure_cached_briefly(server, hosts):
    del hosts.docs[CLAUDE_AI_ID]
    for _ in range(3):
        await refused(server, CLAUDE_AI_ID)
    assert hosts.fetched == [CLAUDE_AI_ID]


async def test_extra_cimd_redirect_hosts(make_server, hosts):
    hosts.add(CLAUDE_AI_ID, cimd_doc(CLAUDE_AI_ID, ["https://claude.com/api/mcp/auth_callback"]))
    s = make_server(cimd_redirect_hosts=["claude.com"])
    resp, _ = await s.authorize(client_id=CLAUDE_AI_ID, redirect_uri="https://claude.com/api/mcp/auth_callback")
    assert resp.status_code == 302


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://claude.ai/api/mcp/auth_callback/extra",
        "https://claude.ai/api/mcp/auth_callback?x=1",
        "https://claude.ai:444/api/mcp/auth_callback",
        "https://CLAUDE.ai/api/mcp/auth_callbacK",
        "https://evil.example/api/mcp/auth_callback",
    ],
)
async def test_wrong_redirect_uri(server, redirect_uri):
    resp, _ = await server.authorize(client_id=CLAUDE_AI_ID, redirect_uri=redirect_uri)
    assert resp.status_code == 400 and "location" not in resp.headers


async def test_missing_redirect_uri(server):
    resp, _ = await server.authorize(client_id=CLAUDE_AI_ID, redirect_uri=None)
    assert resp.status_code == 400 and "location" not in resp.headers


@pytest.mark.parametrize(
    "redirect_uri,ok",
    [
        ("http://localhost:1234/callback", True),
        ("http://localhost/callback", True),
        ("http://127.0.0.1:9/callback", True),
        ("http://localhost:1234/other", False),
        ("http://localhost.evil.example:1234/callback", False),
        ("https://localhost:1234/callback", False),
    ],
)
async def test_loopback_port_is_flexible(server, redirect_uri, ok):
    resp, _ = await server.authorize(client_id=CLI_ID, redirect_uri=redirect_uri)
    assert (resp.status_code == 302) is ok


async def test_pkce_required(server):
    resp, _ = await server.authorize(code_challenge=None)
    assert resp.status_code == 302
    assert query(resp.headers["location"])["error"] == "invalid_request"


async def test_plain_pkce_refused(server):
    resp, _ = await server.authorize(code_challenge_method="plain")
    q = query(resp.headers["location"])
    assert q["error"] == "invalid_request" and q["iss"] == ISSUER


@pytest.mark.parametrize("resource", [None, "", "https://other.example.com/mcp", "https://finance.example.com/mcp2", "https://finance.example.com"])
async def test_missing_or_unknown_resource(server, resource):
    resp, _ = await server.authorize(resource=resource)
    assert resp.status_code == 302
    q = query(resp.headers["location"])
    assert q["error"] == "invalid_target" and q["state"] == "st-123" and q["iss"] == ISSUER


async def test_resource_trailing_slash_is_the_same_resource(server):
    tokens = await server.tokens(resource=FINANCE + "/")
    import jwt

    assert jwt.decode(tokens["access_token"], options={"verify_signature": False})["aud"] == FINANCE


# ---- DCR -----------------------------------------------------------------------------------


async def test_dcr_disabled_by_default(server):
    r = await server.http.post("/register", json={"redirect_uris": [CLAUDE_AI_REDIRECT]})
    assert r.status_code in (404, 405)


async def test_dcr(make_server):
    s = make_server(dcr_enabled=True, dcr_max_clients=2)
    meta = (await s.http.get("/.well-known/oauth-authorization-server")).json()
    assert meta["registration_endpoint"] == f"{ISSUER}/register"

    r = await s.http.post("/register", json={"redirect_uris": ["https://evil.example/cb"], "client_name": "x"})
    assert r.status_code == 400 and r.json()["error"] == "invalid_redirect_uri"

    r = await s.http.post("/register", json={
        "redirect_uris": [CLAUDE_AI_REDIRECT], "client_name": "Claude", "token_endpoint_auth_method": "client_secret_post",
    })
    assert r.status_code == 201, r.text
    client = r.json()
    assert client["client_secret"]

    # The secret is stored hashed, and checked at the token endpoint.
    from wicket.db import Client

    with s.app.state.db.session() as db:
        row = db.get(Client, client["client_id"])
        assert row.secret_hash and client["client_secret"] not in str(row.metadata_json)

    code, verifier, _ = await s.get_code(client_id=client["client_id"], redirect_uri=CLAUDE_AI_REDIRECT)
    form = dict(grant_type="authorization_code", code=code, code_verifier=verifier, redirect_uri=CLAUDE_AI_REDIRECT,
                client_id=client["client_id"], resource=FINANCE)
    bad = await s.token(**form, client_secret="wrong")
    assert bad.status_code == 401
    good = await s.token(**form, client_secret=client["client_secret"])
    assert good.status_code == 200, good.text

    r = await s.http.post("/register", json={"redirect_uris": ["http://localhost/cb"], "token_endpoint_auth_method": "none"})
    assert r.status_code == 201
    r = await s.http.post("/register", json={"redirect_uris": ["http://localhost/cb"], "token_endpoint_auth_method": "none"})
    assert r.status_code == 400 and "limit" in r.json()["error_description"]
