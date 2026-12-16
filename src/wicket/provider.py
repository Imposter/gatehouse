"""The authorization server logic, as an ``mcp`` SDK ``OAuthAuthorizationServerProvider``.

The SDK's handlers do request parsing, PKCE verification, redirect URI and code/token
checks; this class decides which clients exist, which resources and users are allowed, and
issues, rotates and revokes tokens.
"""

from __future__ import annotations

import contextvars
import logging
import time
from typing import Any
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from sqlalchemy import func, select, update

from wicket.audit import Audit
from wicket.cimd import CimdError, CimdFetcher, looks_like_cimd
from wicket.clients import WicketClient, is_loopback_redirect
from wicket.config import ResourceConfig, Settings
from wicket.db import (
    AuthCode,
    Client,
    Database,
    Grant,
    LoginRequest,
    RefreshTokenRow,
    hash_secret,
    new_secret,
    now,
)
from wicket.keys import KeySet

log = logging.getLogger("wicket")

# Set per request by middleware, for the audit log.
client_ip: contextvars.ContextVar[str | None] = contextvars.ContextVar("client_ip", default=None)

# Scope values that are about refresh tokens, not the resource. Refresh tokens are always issued.
IGNORED_SCOPES = {"offline_access"}


class WicketAuthCode(AuthorizationCode):
    grant_id: str | None = None


class WicketRefreshToken(RefreshToken):
    grant_id: str


class WicketProvider(OAuthAuthorizationServerProvider[WicketAuthCode, WicketRefreshToken, AccessToken]):
    def __init__(self, settings: Settings, db: Database, keys: KeySet, cimd: CimdFetcher, audit: Audit):
        self.settings = settings
        self.db = db
        self.keys = keys
        self.cimd = cimd
        self.audit = audit

    def _audit(self, event: str, **kw: Any) -> None:
        self.audit.record(event, ip=client_ip.get(), **kw)

    # ---- clients -------------------------------------------------------------------------

    async def get_client(self, client_id: str) -> WicketClient | None:
        if looks_like_cimd(client_id):
            try:
                return await self.cimd.get(client_id)
            except CimdError as e:
                log.warning("refused client metadata document %s: %s", client_id, e)
                return None
        if not self.settings.dcr_enabled:
            return None
        with self.db.session() as s:
            row = s.get(Client, client_id)
            if row is None:
                return None
            return WicketClient.model_validate(
                {**row.metadata_json, "client_id": row.client_id, "kind": "dcr", "secret_hash": row.secret_hash}
            )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not self.settings.dcr_enabled:  # the route is not mounted, but be explicit
            raise RegistrationError("invalid_client_metadata", "dynamic client registration is disabled")
        for uri in client_info.redirect_uris or []:
            text = str(uri)
            parts = urlsplit(text)
            if parts.fragment:
                raise RegistrationError("invalid_redirect_uri", "redirect URIs must not have a fragment")
            if is_loopback_redirect(text):
                if not self.settings.dcr_allow_loopback_redirects:
                    raise RegistrationError("invalid_redirect_uri", "loopback redirect URIs are not allowed")
            elif parts.scheme != "https" or (parts.hostname or "").lower() not in self.settings.dcr_redirect_hosts:
                raise RegistrationError("invalid_redirect_uri", f"redirect host {parts.hostname!r} is not allowed")
        # (SDK errors are frozen dataclasses: raise them outside `with` blocks.)
        with self.db.session() as s:
            count = s.scalar(select(func.count()).select_from(Client)) or 0
        if count >= self.settings.dcr_max_clients:
            raise RegistrationError("invalid_client_metadata", "client registration limit reached")
        with self.db.session() as s:
            metadata = client_info.model_dump(
                mode="json", exclude={"client_id", "client_secret"}, exclude_none=True
            )
            s.add(
                Client(
                    client_id=client_info.client_id,
                    secret_hash=hash_secret(client_info.client_secret) if client_info.client_secret else None,
                    metadata_json=metadata,
                )
            )
        self._audit("client_registered", client_id=client_info.client_id, name=client_info.client_name)

    # ---- authorization -------------------------------------------------------------------

    def _resolve_resource(self, resource: str | None) -> ResourceConfig:
        if not resource:
            raise AuthorizeError("invalid_target", "the resource parameter (RFC 8707) is required")
        config = self.settings.resource(resource)
        if config is None:
            raise AuthorizeError("invalid_target", "unknown resource")
        return config

    @staticmethod
    def _resolve_scopes(config: ResourceConfig, requested: list[str] | None) -> list[str]:
        wanted = [s for s in (requested or []) if s not in IGNORED_SCOPES]
        if not wanted:
            return list(config.scopes)
        unknown = [s for s in wanted if s not in config.scopes]
        if unknown:
            raise AuthorizeError("invalid_scope", f"scope not offered by this resource: {' '.join(unknown)}")
        return list(dict.fromkeys(wanted))

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        config = self._resolve_resource(params.resource)
        scopes = self._resolve_scopes(config, params.scopes)
        request_id = new_secret()
        with self.db.session() as s:
            s.add(
                LoginRequest(
                    id_hash=hash_secret(request_id),
                    client_id=client.client_id,
                    params={
                        "state": params.state,
                        "scopes": scopes,
                        "code_challenge": params.code_challenge,
                        "redirect_uri": str(params.redirect_uri),
                        "redirect_uri_explicit": params.redirect_uri_provided_explicitly,
                        "resource": config.url,
                    },
                    expires_at=now() + self.settings.login_request_ttl,
                )
            )
        return self.settings.endpoint(f"/login?request={request_id}")

    def client_redirect(self, params: dict[str, Any], **query: str | None) -> str:
        """Redirect back to the client, with ``state`` and the RFC 9207 ``iss`` parameter."""
        return construct_redirect_uri(params["redirect_uri"], **query, state=params.get("state"), iss=self.settings.issuer)

    def issue_code(self, login: LoginRequest) -> str:
        """Called once the user has logged in and consented. Returns the client redirect URL."""
        p = login.params
        code = new_secret()
        with self.db.session() as s:
            s.add(
                AuthCode(
                    code_hash=hash_secret(code),
                    client_id=login.client_id,
                    redirect_uri=p["redirect_uri"],
                    redirect_uri_explicit=p["redirect_uri_explicit"],
                    code_challenge=p["code_challenge"],
                    scopes=p["scopes"],
                    resource=p["resource"],
                    subject=login.subject or "",
                    email=login.email,
                    expires_at=now() + self.settings.authorization_code_ttl,
                )
            )
            s.execute(
                update(LoginRequest).where(LoginRequest.id_hash == login.id_hash).values(completed_at=now())
            )
        self._audit("code_issued", client_id=login.client_id, subject=login.subject, resource=p["resource"])
        return self.client_redirect(p, code=code)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> WicketAuthCode | None:
        replay: dict[str, Any] | None = None
        with self.db.session() as s:
            row = s.get(AuthCode, hash_secret(authorization_code))
            if row is None or row.client_id != client.client_id:
                return None
            if row.used_at is not None:
                # OAuth 2.1 §4.1.3: a replayed code revokes the tokens issued from it.
                if row.grant_id:
                    self._revoke_grant(s, row.grant_id, "code_reuse")
                replay = {"client_id": row.client_id, "subject": row.subject, "grant_id": row.grant_id}
            else:
                code = WicketAuthCode(
                    code=authorization_code,
                    scopes=row.scopes,
                    expires_at=float(row.expires_at),
                    client_id=row.client_id,
                    code_challenge=row.code_challenge,
                    redirect_uri=row.redirect_uri,
                    redirect_uri_provided_explicitly=row.redirect_uri_explicit,
                    resource=row.resource,
                    subject=row.subject,
                )
        if replay is not None:
            self._audit("code_reuse_detected", **replay)
            return None
        return code

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: WicketAuthCode
    ) -> OAuthToken:
        code_hash = hash_secret(authorization_code.code)
        t = now()
        with self.db.session() as s:
            row = s.get(AuthCode, code_hash)
            if row is None or self.settings.resource(row.resource) is None:
                failure = ("invalid_target", "resource is no longer configured")
            elif not s.execute(
                update(AuthCode).where(AuthCode.code_hash == code_hash, AuthCode.used_at.is_(None)).values(used_at=t)
            ).rowcount:
                failure = ("invalid_grant", "authorization code has already been used")
            else:
                failure = None
        if failure:
            raise TokenError(*failure)  # type: ignore[arg-type]
        with self.db.session() as s:
            row = s.get(AuthCode, code_hash)
            assert row is not None
            grant = Grant(
                id=new_secret(24),
                client_id=row.client_id,
                subject=row.subject,
                email=row.email,
                resource=row.resource,
                scopes=row.scopes,
                created_at=t,
                last_used_at=t,
                absolute_expires_at=t + self.settings.refresh_token_absolute_ttl,
            )
            s.add(grant)
            s.flush()
            row.grant_id = grant.id
            token = self._issue(s, grant, row.scopes)
        self._audit("grant_created", client_id=grant.client_id, subject=grant.subject, resource=grant.resource, grant_id=grant.id)
        return token

    # ---- refresh -------------------------------------------------------------------------

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> WicketRefreshToken | None:
        reused: Grant | None = None
        with self.db.session() as s:
            row = s.get(RefreshTokenRow, hash_secret(refresh_token))
            if row is None:
                return None
            grant = s.get(Grant, row.grant_id)
            if grant is None or grant.revoked_at is not None or grant.client_id != client.client_id:
                return None
            if row.used_at is not None:
                # A rotated-out token came back: someone else may hold the family. Kill it.
                self._revoke_grant(s, grant.id, "refresh_reuse")
                reused = grant
        if reused is not None:
            self._audit("refresh_reuse_detected", client_id=reused.client_id, subject=reused.subject, grant_id=reused.id)
            return None
        return WicketRefreshToken(
            token=refresh_token,
            client_id=grant.client_id,
            scopes=grant.scopes,
            expires_at=min(row.expires_at, grant.absolute_expires_at),
            resource=grant.resource,
            subject=grant.subject,
            grant_id=grant.id,
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: WicketRefreshToken, scopes: list[str]
    ) -> OAuthToken:
        t = now()
        failure: tuple[str, str] | None = None  # (audit event, error description)
        token: OAuthToken | None = None
        with self.db.session() as s:
            claimed = s.execute(
                update(RefreshTokenRow)
                .where(RefreshTokenRow.token_hash == hash_secret(refresh_token.token), RefreshTokenRow.used_at.is_(None))
                .values(used_at=t)
            ).rowcount
            grant = s.get(Grant, refresh_token.grant_id)
            config = self.settings.resource(grant.resource) if grant else None
            if grant is None or grant.revoked_at is not None:
                failure = ("", "refresh token is not valid")
            elif not claimed:
                # Lost a race with another use of the same token: treat it as reuse.
                self._revoke_grant(s, grant.id, "refresh_reuse")
                failure = ("refresh_reuse_detected", "refresh token is not valid")
            elif config is None or not config.allows(grant.subject, grant.email, email_verified=True):
                self._revoke_grant(s, grant.id, "policy")
                failure = ("refresh_denied", "access to this resource is no longer allowed")
            else:
                grant.last_used_at = t
                token = self._issue(s, grant, scopes)
        if failure is not None or token is None:
            event, description = failure or ("", "refresh token is not valid")
            if event and grant is not None:
                self._audit(event, client_id=grant.client_id, subject=grant.subject, grant_id=grant.id)
            raise TokenError("invalid_grant", description)
        assert grant is not None
        self._audit("token_refreshed", client_id=grant.client_id, subject=grant.subject, resource=grant.resource, grant_id=grant.id)
        return token

    def _issue(self, s: Any, grant: Grant, scopes: list[str]) -> OAuthToken:
        t = int(time.time())
        refresh = new_secret()
        s.add(
            RefreshTokenRow(
                token_hash=hash_secret(refresh),
                grant_id=grant.id,
                created_at=t,
                expires_at=min(t + self.settings.refresh_token_sliding_ttl, grant.absolute_expires_at),
            )
        )
        claims: dict[str, Any] = {
            "iss": self.settings.issuer,
            "sub": grant.subject,
            "aud": grant.resource,
            "client_id": grant.client_id,
            "scope": " ".join(scopes),
            "iat": t,
            "nbf": t,
            "exp": t + self.settings.access_token_ttl,
            "jti": new_secret(16),
            "sid": grant.id,
        }
        if grant.email:
            claims["email"] = grant.email
        return OAuthToken(
            access_token=self.keys.sign(claims),
            expires_in=self.settings.access_token_ttl,
            scope=" ".join(scopes) or None,
            refresh_token=refresh,
        )

    # ---- access tokens and revocation ----------------------------------------------------

    async def load_access_token(self, token: str) -> AccessToken | None:
        claims = self.keys.verify(token, self.settings.issuer)
        if claims is None or self.settings.resource(claims["aud"]) is None:
            return None
        return AccessToken(
            token=token,
            client_id=claims["client_id"],
            scopes=claims.get("scope", "").split(),
            expires_at=claims["exp"],
            resource=claims["aud"],
            subject=claims["sub"],
            claims=claims,
        )

    async def revoke_token(self, token: AccessToken | WicketRefreshToken) -> None:
        grant_id = token.grant_id if isinstance(token, WicketRefreshToken) else (token.claims or {}).get("sid")
        if not grant_id:
            return
        with self.db.session() as s:
            changed = self._revoke_grant(s, grant_id, "revoked_by_client")
        if changed:
            self._audit("grant_revoked", client_id=token.client_id, subject=token.subject, grant_id=grant_id, by="client")

    def _revoke_grant(self, s: Any, grant_id: str, reason: str) -> bool:
        changed = s.execute(
            update(Grant).where(Grant.id == grant_id, Grant.revoked_at.is_(None)).values(revoked_at=now(), revoked_reason=reason)
        ).rowcount
        return bool(changed)

    def resource_for_grant(self, grant_type: str, value: str) -> str | None:
        """The resource a code or refresh token was issued for, to check the token request's ``resource``."""
        with self.db.session() as s:
            if grant_type == "authorization_code":
                row = s.get(AuthCode, hash_secret(value))
                return row.resource if row else None
            if grant_type == "refresh_token":
                rt = s.get(RefreshTokenRow, hash_secret(value))
                grant = s.get(Grant, rt.grant_id) if rt else None
                return grant.resource if grant else None
        return None
