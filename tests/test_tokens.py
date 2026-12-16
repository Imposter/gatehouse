"""Token endpoint: PKCE, code reuse, resource checks, refresh rotation and reuse, revocation, CLI."""

from __future__ import annotations

import jwt
from sqlalchemy import update

from conftest import ALICE, CLI_ID, FINANCE, SCRAPE
from wicket.db import AuditEvent, Grant, RefreshTokenRow, now


def events(server) -> list[str]:
    with server.app.state.db.session() as s:
        return [e.event for e in s.query(AuditEvent).order_by(AuditEvent.id)]


async def exchange(server, code, verifier, redirect_uri, **extra):
    form = dict(grant_type="authorization_code", code=code, code_verifier=verifier, redirect_uri=redirect_uri,
                client_id=CLI_ID, resource=FINANCE)
    form.update(extra)
    return await server.token(**form)


async def test_wrong_code_verifier(server):
    code, _, redirect = await server.get_code()
    r = await exchange(server, code, "x" * 50, redirect)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_token_redirect_uri_must_match(server):
    code, verifier, _ = await server.get_code(redirect_uri="http://localhost:1111/callback")
    r = await exchange(server, code, verifier, "http://localhost:2222/callback")
    assert r.status_code == 400


async def test_code_for_other_client(server):
    code, verifier, redirect = await server.get_code()
    r = await exchange(server, code, verifier, redirect, client_id="https://claude.ai/oauth/mcp-client-metadata.json")
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_code_reuse_revokes_grant(server):
    code, verifier, redirect = await server.get_code()
    first = await exchange(server, code, verifier, redirect)
    assert first.status_code == 200
    second = await exchange(server, code, verifier, redirect)
    assert second.status_code == 400 and second.json()["error"] == "invalid_grant"
    assert "code_reuse_detected" in events(server)
    r = await server.refresh(first.json()["refresh_token"])
    assert r.status_code == 400


async def test_expired_code(server):
    code, verifier, redirect = await server.get_code()
    from wicket.db import AuthCode

    with server.app.state.db.session() as s:
        s.execute(update(AuthCode).values(expires_at=now() - 1))
    r = await exchange(server, code, verifier, redirect)
    assert r.status_code == 400 and "expired" in r.json()["error_description"]


async def test_token_resource_must_match_grant(server):
    code, verifier, redirect = await server.get_code()
    r = await exchange(server, code, verifier, redirect, resource=SCRAPE)
    assert r.status_code == 400 and r.json()["error"] == "invalid_target"
    r = await exchange(server, code, verifier, redirect, resource="https://unknown.example/mcp")
    assert r.json()["error"] == "invalid_target"
    # resource may be omitted at the token endpoint; the grant's resource is used.
    r = await exchange(server, code, verifier, redirect, resource=None)
    assert r.status_code == 200
    assert jwt.decode(r.json()["access_token"], options={"verify_signature": False})["aud"] == FINANCE


async def test_refresh_rotation_and_reuse_detection(server):
    t1 = await server.tokens()
    r = await server.refresh(t1["refresh_token"], resource=FINANCE)
    assert r.status_code == 200, r.text
    t2 = r.json()
    assert t2["refresh_token"] != t1["refresh_token"]
    claims = jwt.decode(t2["access_token"], options={"verify_signature": False})
    assert claims["aud"] == FINANCE and claims["sub"] == "alice-sub"

    t3 = (await server.refresh(t2["refresh_token"])).json()

    # The rotated-out token comes back: refused, and the whole family is revoked.
    reuse = await server.refresh(t1["refresh_token"])
    assert reuse.status_code == 400 and reuse.json()["error"] == "invalid_grant"
    assert (await server.refresh(t3["refresh_token"])).status_code == 400
    assert "refresh_reuse_detected" in events(server)
    with server.app.state.db.session() as s:
        assert s.query(Grant).one().revoked_reason == "refresh_reuse"


async def test_refresh_downscope(server):
    t1 = await server.tokens()
    r = await server.refresh(t1["refresh_token"], scope="finance:read")
    assert r.json()["scope"] == "finance:read"
    r = await server.refresh(r.json()["refresh_token"], scope="finance:admin")
    assert r.status_code == 400 and r.json()["error"] == "invalid_scope"


async def test_refresh_resource_must_match(server):
    t1 = await server.tokens()
    r = await server.refresh(t1["refresh_token"], resource=SCRAPE)
    assert r.json()["error"] == "invalid_target"


async def test_refresh_by_other_client(server):
    t1 = await server.tokens()
    r = await server.refresh(t1["refresh_token"], client_id="https://claude.ai/oauth/mcp-client-metadata.json")
    assert r.status_code == 400


async def test_refresh_sliding_expiry(server):
    t1 = await server.tokens()
    with server.app.state.db.session() as s:
        row = s.query(RefreshTokenRow).one()
        assert row.expires_at - row.created_at == server.settings.refresh_token_sliding_ttl
        s.execute(update(RefreshTokenRow).values(expires_at=now() - 1))
    r = await server.refresh(t1["refresh_token"])
    assert r.status_code == 400


async def test_refresh_absolute_expiry(server):
    t1 = await server.tokens()
    with server.app.state.db.session() as s:
        s.execute(update(Grant).values(absolute_expires_at=now() - 1))
    r = await server.refresh(t1["refresh_token"])
    assert r.status_code == 400


async def test_refresh_never_outlives_absolute(make_server):
    s = make_server(refresh_token_sliding_ttl=100, refresh_token_absolute_ttl=150)
    t1 = await s.tokens()
    with s.app.state.db.session() as db:
        db.execute(update(Grant).values(absolute_expires_at=now() + 30))
    t2 = (await s.refresh(t1["refresh_token"])).json()
    with s.app.state.db.session() as db:
        newest = db.query(RefreshTokenRow).filter(RefreshTokenRow.used_at.is_(None)).one()
        grant = db.query(Grant).one()
        assert newest.expires_at == grant.absolute_expires_at
    assert t2["refresh_token"]


async def test_refresh_rechecks_allowlist(make_server, tmp_path):
    s = make_server()
    t1 = await s.tokens()
    s.settings.resources[0].allowed_emails = []
    s.settings.resources[0].allowed_subjects = []
    r = await s.refresh(t1["refresh_token"])
    assert r.status_code == 400
    assert "refresh_denied" in events(s)


async def test_revoke_refresh_token(server):
    t1 = await server.tokens()
    r = await server.http.post("/revoke", data={"token": t1["refresh_token"], "client_id": CLI_ID, "token_type_hint": "refresh_token"})
    assert r.status_code == 200
    assert (await server.refresh(t1["refresh_token"])).status_code == 400
    assert "grant_revoked" in events(server)


async def test_revoke_via_access_token(server):
    t1 = await server.tokens()
    r = await server.http.post("/revoke", data={"token": t1["access_token"], "client_id": CLI_ID})
    assert r.status_code == 200
    assert (await server.refresh(t1["refresh_token"])).status_code == 400


async def test_revoke_other_clients_token_is_ignored(server):
    t1 = await server.tokens()
    r = await server.http.post("/revoke", data={"token": t1["refresh_token"], "client_id": "https://claude.ai/oauth/mcp-client-metadata.json"})
    assert r.status_code == 200
    assert (await server.refresh(t1["refresh_token"])).status_code == 200


async def test_revoke_unknown_token(server):
    r = await server.http.post("/revoke", data={"token": "nope", "client_id": CLI_ID})
    assert r.status_code == 200


async def test_tokens_are_stored_hashed(server):
    t1 = await server.tokens()
    import sqlite3

    raw = sqlite3.connect(server.settings.database_url.removeprefix("sqlite:///"))
    dump = "\n".join(raw.iterdump())
    assert t1["refresh_token"] not in dump and t1["access_token"] not in dump


async def test_rate_limit(make_server):
    s = make_server(rate_limit_token=3)
    for _ in range(3):
        assert (await s.token(grant_type="refresh_token", refresh_token="x", client_id=CLI_ID)).status_code != 429
    r = await s.token(grant_type="refresh_token", refresh_token="x", client_id=CLI_ID)
    assert r.status_code == 429 and r.headers["retry-after"] == "60"


async def test_cli_grants(server, monkeypatch, capsys):
    from wicket.cli import main

    t1 = await server.tokens()
    monkeypatch.setenv("WICKET_DATABASE_URL", server.settings.database_url)
    main(["grants", "list"])
    out = capsys.readouterr().out
    assert "alice@example.com" in out and FINANCE in out
    main(["grants", "revoke", "--subject", "alice@example.com"])
    assert "revoked 1" in capsys.readouterr().out
    assert (await server.refresh(t1["refresh_token"])).status_code == 400
    main(["audit"])
    out = capsys.readouterr().out
    assert "grant_revoked" in out and t1["refresh_token"] not in out
