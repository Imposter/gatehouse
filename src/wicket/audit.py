"""Audit log of grants, refreshes, revocations and refusals. Never record token values."""

from __future__ import annotations

import logging
from typing import Any

from wicket.db import AuditEvent, Database

log = logging.getLogger("wicket.audit")


class Audit:
    def __init__(self, db: Database):
        self.db = db

    def record(
        self,
        event: str,
        *,
        client_id: str | None = None,
        subject: str | None = None,
        resource: str | None = None,
        grant_id: str | None = None,
        ip: str | None = None,
        **detail: Any,
    ) -> None:
        with self.db.session() as s:
            s.add(
                AuditEvent(
                    event=event,
                    client_id=client_id,
                    subject=subject,
                    resource=resource,
                    grant_id=grant_id,
                    ip=ip,
                    detail=detail or None,
                )
            )
        log.info(
            "%s client=%s subject=%s resource=%s grant=%s %s",
            event, client_id, subject, resource, grant_id, detail or "",
        )
