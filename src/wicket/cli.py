"""``wicket`` command line: serve, migrate, list and revoke grants, read the audit log."""

from __future__ import annotations

import argparse
import os
import json
import sys
from datetime import UTC, datetime

from sqlalchemy import or_, select, update

from wicket.config import Settings
from wicket.db import AuditEvent, Database, Grant, now
from wicket.keys import generate_private_key_pem


def _ts(t: int | None) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M") if t else "-"


def _db() -> Database:
    # Admin commands only need the database, not the full server configuration.
    url = os.environ.get("WICKET_DATABASE_URL") or Settings.model_fields["database_url"].default
    return Database(url)


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from wicket.app import create_app

    settings = Settings()  # type: ignore[call-arg]
    uvicorn.run(
        create_app(settings),
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips=args.forwarded_allow_ips,
        log_level="info",
    )


def cmd_migrate(args: argparse.Namespace) -> None:
    _db().migrate()
    print("database is up to date")


def cmd_grants_list(args: argparse.Namespace) -> None:
    with _db().session() as s:
        q = select(Grant).order_by(Grant.last_used_at.desc())
        if not args.all:
            q = q.where(Grant.revoked_at.is_(None), Grant.absolute_expires_at > now())
        if args.subject:
            q = q.where(or_(Grant.subject == args.subject, Grant.email == args.subject.lower()))
        if args.client:
            q = q.where(Grant.client_id == args.client)
        rows = s.scalars(q).all()
    if args.json:
        print(json.dumps([
            {
                "id": g.id, "client_id": g.client_id, "subject": g.subject, "email": g.email,
                "resource": g.resource, "scopes": g.scopes, "created_at": g.created_at,
                "last_used_at": g.last_used_at, "expires_at": g.absolute_expires_at,
                "revoked_at": g.revoked_at, "revoked_reason": g.revoked_reason,
            }
            for g in rows
        ], indent=2))
        return
    if not rows:
        print("no grants")
        return
    for g in rows:
        state = f"revoked {_ts(g.revoked_at)} ({g.revoked_reason})" if g.revoked_at else f"expires {_ts(g.absolute_expires_at)}"
        print(f"{g.id}  {g.email or g.subject}  {g.resource}")
        print(f"    client {g.client_id}  last used {_ts(g.last_used_at)}  {state}")


def cmd_grants_revoke(args: argparse.Namespace) -> None:
    if not (args.grant_id or args.subject or args.client):
        sys.exit("give a grant id, --subject or --client")
    db = _db()
    with db.session() as s:
        q = update(Grant).where(Grant.revoked_at.is_(None))
        if args.grant_id:
            q = q.where(Grant.id == args.grant_id)
        if args.subject:
            q = q.where(or_(Grant.subject == args.subject, Grant.email == args.subject.lower()))
        if args.client:
            q = q.where(Grant.client_id == args.client)
        count = s.execute(q.values(revoked_at=now(), revoked_reason="revoked_by_admin")).rowcount
    from wicket.audit import Audit

    Audit(db).record(
        "grant_revoked", grant_id=args.grant_id, subject=args.subject, client_id=args.client, by="admin", count=count
    )
    print(f"revoked {count} grant(s); their access tokens stay valid until they expire")


def cmd_audit(args: argparse.Namespace) -> None:
    with _db().session() as s:
        q = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(args.limit)
        if args.event:
            q = q.where(AuditEvent.event == args.event)
        rows = list(reversed(s.scalars(q).all()))
    for e in rows:
        extra = f" {json.dumps(e.detail)}" if e.detail else ""
        print(f"{_ts(e.ts)}  {e.event:<22} {e.subject or '-'}  {e.client_id or '-'}  {e.resource or '-'}  ip={e.ip or '-'}{extra}")


def cmd_keygen(args: argparse.Namespace) -> None:
    sys.stdout.write(generate_private_key_pem().decode())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="wicket", description="OAuth 2.1 authorization server for MCP")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="run the server")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--forwarded-allow-ips", default="127.0.0.1", help="proxies trusted for X-Forwarded-For")
    p.set_defaults(func=cmd_serve)

    sub.add_parser("migrate", help="create or upgrade the database").set_defaults(func=cmd_migrate)

    g = sub.add_parser("grants", help="list or revoke grants").add_subparsers(dest="grants_command", required=True)
    gl = g.add_parser("list", help="list active grants")
    gl.add_argument("--all", action="store_true", help="include revoked and expired grants")
    gl.add_argument("--subject", help="filter by subject or email")
    gl.add_argument("--client", help="filter by client_id")
    gl.add_argument("--json", action="store_true")
    gl.set_defaults(func=cmd_grants_list)
    gr = g.add_parser("revoke", help="revoke grants (their refresh tokens stop working)")
    gr.add_argument("grant_id", nargs="?")
    gr.add_argument("--subject", help="revoke all grants of this subject or email")
    gr.add_argument("--client", help="revoke all grants of this client_id")
    gr.set_defaults(func=cmd_grants_revoke)

    a = sub.add_parser("audit", help="show the audit log")
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--event")
    a.set_defaults(func=cmd_audit)

    sub.add_parser("keygen", help="print a new RSA signing key (PEM)").set_defaults(func=cmd_keygen)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
