"""The authorization code + PKCE flow, metadata, consent and the user allowlist."""

from __future__ import annotations

import jwt
import pytest
from jwt import PyJWKClient  # noqa: F401  (documents what resource servers use)

from conftest import (
    ALICE,
    BOB,
    CLAUDE_AI_ID,
    CLAUDE_AI_REDIRECT,
    CLI_ID,
    FINANCE,
    ISSUER,
    MALLORY,
    SCRAPE,
    base_settings,
    query,
)
from wicket.db import AuditEvent


def verify(server, token: str, audience: str) -> dict:
    jwk = server.jwks()["keys"][0]
    key = jwt.PyJWK(jwk)
    return jwt.decode(token, key, algorithms=["RS256"], audience=audience, issuer=ISSUER)


def events(server) -> list[str]:
    with server.app.state.db.session() as s:
        return [e.event for e in s.query(AuditEvent).order_by(AuditEvent.id)]


async def test_metadata(server):
    r = await server.http.get("/.well-known/oauth-authorization-server")
    assert r.status_code == 200
    m = r.json()
    assert m["issuer"] == ISSUER
    assert m["authorization_endpoint"] == f"{ISSUER}/authorize"
    assert m["token_endpoint"] == f"{ISSUER}/token"
    assert m["revocation_endpoint"] == f"{ISSUER}/revoke"
    assert m["jwks_uri"] == f"{ISSUER}/jwks.json"
    assert m["code_challenge_methods_supported"] == ["S256"]
    assert m["client_id_metadata_document_supported"] is True
    assert m["authorization_response_iss_parameter_supported"] is True
    assert m["token_endpoint_auth_methods_supported"] == ["none"]
    assert m["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert "registration_endpoint" not in m
    assert m["scopes_supported"] == ["finance:read", "finance:write"]
    jwks = (await server.http.get("/jwks.json")).json()
    assert jwks["keys"][0]["alg"] == "RS256" and jwks["keys"][0]["kid"]
    assert "d" not in jwks["keys"][0]


async def test_metadata_path_insertion(make_server):
    s = make_server(issuer="https://example.com/auth")
    m = (await s.http.get("https://example.com/.well-known/oauth-authorization-server/auth")).json()
    assert m["issuer"] == "https://example.com/auth"
    assert m["authorization_endpoint"] == "https://example.com/auth/authorize"
    assert (await s.http.get("https://example.com/auth/.well-known/oauth-authorization-server")).status_code == 200
    assert (await s.http.get("https://example.com/.well-known/oauth-authorization-server")).status_code == 404


async def test_full_flow_with_consent(server):
    resp, verifier = await server.authorize(redirect_uri="http://localhost:53121/callback", scope="finance:read")
    cb = await server.login(resp, ALICE)
    assert cb.status_code == 303 and cb.headers["location"] == f"{ISSUER}/consent"
    page = await server.http.get("/consent")
    assert "Claude Code" in page.text and "localhost" in page.text and "finance:read" in page.text
    assert page.headers["x-frame-options"] == "DENY"
    done = await server.consent()
    loc = done.headers["location"]
    assert loc.startswith("http://localhost:53121/callback?")
    q = query(loc)
    assert q["state"] == "st-123" and q["iss"] == ISSUER

    r = await server.token(
        grant_type="authorization_code", code=q["code"], code_verifier=verifier,
        redirect_uri="http://localhost:53121/callback", client_id=CLI_ID, resource=FINANCE,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 600 and body["scope"] == "finance:read"
    assert r.headers["cache-control"] == "no-store"
    claims = verify(server, body["access_token"], FINANCE)
    assert claims["sub"] == "alice-sub" and claims["email"] == "alice@example.com"
    assert claims["client_id"] == CLI_ID and claims["scope"] == "finance:read"
    assert claims["exp"] - claims["iat"] == 600
    assert jwt.get_unverified_header(body["access_token"])["typ"] == "at+jwt"
    with pytest.raises(jwt.InvalidAudienceError):
        verify(server, body["access_token"], SCRAPE)
    assert events(server) == ["code_issued", "grant_created"]


async def test_default_scopes_are_the_resources(server):
    tokens = await server.tokens()
    assert tokens["scope"] == "finance:read finance:write"


async def test_offline_access_is_ignored(server):
    tokens = await server.tokens(scope="finance:read offline_access")
    assert tokens["scope"] == "finance:read" and tokens["refresh_token"]


async def test_unknown_scope_refused(server):
    resp, _ = await server.authorize(scope="finance:admin")
    q = query(resp.headers["location"])
    assert q["error"] == "invalid_scope" and q["iss"] == ISSUER


async def test_claude_ai_skips_consent(server):
    resp, verifier = await server.authorize(client_id=CLAUDE_AI_ID, redirect_uri=CLAUDE_AI_REDIRECT)
    cb = await server.login(resp, ALICE)
    assert cb.status_code == 303 and cb.headers["location"].startswith(CLAUDE_AI_REDIRECT + "?")
    q = query(cb.headers["location"])
    r = await server.token(grant_type="authorization_code", code=q["code"], code_verifier=verifier,
                           redirect_uri=CLAUDE_AI_REDIRECT, client_id=CLAUDE_AI_ID, resource=FINANCE)
    assert r.status_code == 200


async def test_loopback_redirect_always_asks_consent_even_for_trusted_host(make_server, hosts):
    from conftest import cimd_doc

    hosts.add(CLAUDE_AI_ID, cimd_doc(CLAUDE_AI_ID, [CLAUDE_AI_REDIRECT, "http://localhost/cb"]))
    s = make_server()
    resp, _ = await s.authorize(client_id=CLAUDE_AI_ID, redirect_uri="http://localhost:4000/cb")
    cb = await s.login(resp, ALICE)
    assert cb.headers["location"] == f"{ISSUER}/consent"


async def test_user_not_allowlisted(server):
    resp, _ = await server.authorize()
    cb = await server.login(resp, MALLORY)
    q = query(cb.headers["location"])
    assert q["error"] == "access_denied" and q["state"] == "st-123" and q["iss"] == ISSUER
    assert "login_denied" in events(server)


async def test_unverified_email_is_not_enough(server):
    resp, _ = await server.authorize()
    cb = await server.login(resp, {**ALICE, "email_verified": False})
    assert query(cb.headers["location"])["error"] == "access_denied"


async def test_allowlist_is_per_resource(server):
    # Bob is allowed on the scrape resource by subject, but not on finance.
    tokens = await server.tokens(user=BOB, resource=SCRAPE)
    assert verify(server, tokens["access_token"], SCRAPE)["sub"] == "bob-sub"
    resp, _ = await server.authorize(resource=FINANCE)
    cb = await server.login(resp, BOB)
    assert query(cb.headers["location"])["error"] == "access_denied"


async def test_consent_deny(server):
    resp, _ = await server.authorize()
    await server.login(resp, ALICE)
    done = await server.consent("deny")
    q = query(done.headers["location"])
    assert q["error"] == "access_denied" and q["iss"] == ISSUER
    assert "consent_denied" in events(server)


@pytest.mark.parametrize("csrf", ["wrong", "", None])
async def test_consent_csrf(server, csrf):
    resp, _ = await server.authorize()
    await server.login(resp, ALICE)
    data = {"decision": "allow"}
    if csrf is not None:
        data["csrf"] = csrf
    r = await server.http.post("/consent", data=data)
    assert r.status_code == 403
    assert "code_issued" not in events(server)


async def test_consent_needs_the_session(server):
    """A consent form posted from another browser (without the session cookie) is refused."""
    resp, _ = await server.authorize()
    await server.login(resp, ALICE)
    page = await server.http.get("/consent")
    csrf = page.text.split('name="csrf" value="')[1].split('"')[0]
    server.http.cookies.clear()
    r = await server.http.post("/consent", data={"csrf": csrf, "decision": "allow"})
    assert r.status_code == 400
    assert "code_issued" not in events(server)


async def test_login_request_single_use(server):
    resp, _ = await server.authorize()
    login_url = resp.headers["location"]
    await server.login(resp, ALICE)
    await server.consent()
    again = await server.http.get(login_url)
    assert again.status_code == 400


async def test_callback_without_login_session(server):
    r = await server.http.get("/callback", params={"code": "x", "state": "y"})
    assert r.status_code == 400


async def test_settings_file_variants(tmp_path, monkeypatch):
    secret = tmp_path / "secret"
    secret.write_text("from-a-file\n")
    resources = tmp_path / "resources.json"
    resources.write_text('[{"url": "https://Finance.Example.com/mcp/", "allowed_emails": ["a@b.c"]}]')
    monkeypatch.setenv("WICKET_UPSTREAM_CLIENT_SECRET_FILE", str(secret))
    monkeypatch.setenv("WICKET_RESOURCES_FILE", str(resources))
    for k in ("issuer", "secret_key", "upstream_issuer", "upstream_client_id"):
        monkeypatch.setenv(f"WICKET_{k.upper()}", "https://x.example" if "issuer" in k else "v")
    from wicket.config import Settings

    s = Settings()
    assert s.upstream_client_secret.get_secret_value() == "from-a-file"
    assert s.resources[0].url == "https://finance.example.com/mcp"
    assert s.resource("https://finance.example.com/mcp/") is s.resources[0]


def test_resource_needs_a_policy(tmp_path):
    with pytest.raises(ValueError, match="allowed_emails"):
        base_settings(tmp_path, resources=[{"url": FINANCE}])
