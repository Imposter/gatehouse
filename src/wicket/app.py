"""The ASGI application: SDK OAuth handlers plus upstream login, consent, metadata and JWKS."""

from __future__ import annotations

import base64
import binascii
import hmac
import logging
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

import httpx2
from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import FastAPI
from jinja2 import Environment, PackageLoader, select_autoescape
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.server.transport_security import DEFAULT_MAX_REQUEST_BODY_SIZE, RequestBodyLimitMiddleware
from mcp.shared.auth import OAuthClientInformationFull, OAuthMetadata
from sqlalchemy import update
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, request_response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from wicket.audit import Audit
from wicket.cimd import CimdFetcher, Resolver
from wicket.clients import WicketClient, is_loopback_redirect
from wicket.config import Settings
from wicket.db import Database, LoginRequest, hash_secret, new_secret, now
from wicket.keys import KeySet
from wicket.provider import WicketProvider, client_ip
from wicket.ratelimit import RateLimitMiddleware

log = logging.getLogger("wicket")

SESSION_REQUEST = "wicket_request"
SESSION_CSRF = "wicket_csrf"

templates = Environment(loader=PackageLoader("wicket"), autoescape=select_autoescape(["html"]))


def _page(name: str, status: int = 200, **ctx: Any) -> HTMLResponse:
    return HTMLResponse(templates.get_template(name).render(**ctx), status_code=status, headers={"Cache-Control": "no-store"})


# ---- ASGI helpers --------------------------------------------------------------------------


def _cors(app: ASGIApp, methods: list[str]) -> ASGIApp:
    return CORSMiddleware(
        app, allow_origins=["*"], allow_methods=methods, allow_headers=["Authorization", "Content-Type", "MCP-Protocol-Version"]
    )


def _limited(app: ASGIApp) -> ASGIApp:
    return RequestBodyLimitMiddleware(app, DEFAULT_MAX_REQUEST_BODY_SIZE)


class IssParameterMiddleware:
    """Add the RFC 9207 ``iss`` parameter to every redirect from /authorize back to a client
    (the SDK's handler sends error redirects without it). Redirects within this server are left alone."""

    def __init__(self, app: ASGIApp, issuer: str):
        self.app = app
        self.issuer = issuer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start" and message["status"] in (302, 303):
                headers = []
                for k, v in message.get("headers", []):
                    if k.lower() == b"location":
                        loc = v.decode("latin-1")
                        query = urlsplit(loc).query
                        if not loc.startswith(self.issuer + "/") and "iss" not in parse_qs(query):
                            sep = "&" if query else "?"
                            loc = f"{loc}{sep}iss={quote(self.issuer, safe='')}"
                        v = loc.encode("latin-1")
                    headers.append((k, v))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class RequestContextMiddleware:
    """Records the client IP for the audit log and adds security headers to every response."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        token = client_ip.set(client[0] if client else None)

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                    (b"content-security-policy", b"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
                ]
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            client_ip.reset(token)


# ---- client authentication and token endpoint ---------------------------------------------


class HashedSecretAuthenticator(ClientAuthenticator):
    """The SDK authenticator compares plaintext secrets; DCR secrets are stored hashed here."""

    async def authenticate_request(self, request: Request) -> OAuthClientInformationFull:
        form = await request.form()
        client_id = form.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise AuthenticationError("Missing client_id")
        client = await self.provider.get_client(client_id)
        if not isinstance(client, WicketClient):
            raise AuthenticationError("Invalid client_id")
        method = client.token_endpoint_auth_method or "none"
        if method == "none":
            if client.secret_hash:
                raise AuthenticationError("Client secret is required")
            return client
        presented: str | None = None
        if method == "client_secret_basic":
            header = request.headers.get("Authorization", "")
            if not header.startswith("Basic "):
                raise AuthenticationError("Missing Basic authentication")
            try:
                basic_id, presented = base64.b64decode(header[6:]).decode().split(":", 1)
            except (ValueError, UnicodeDecodeError, binascii.Error):
                raise AuthenticationError("Invalid Basic authentication header") from None
            if unquote(basic_id) != client_id:
                raise AuthenticationError("Client ID mismatch in Basic auth")
            presented = unquote(presented)
        elif method == "client_secret_post":
            value = form.get("client_secret")
            presented = value if isinstance(value, str) else None
        else:
            raise AuthenticationError("Unsupported client authentication method")
        if not presented or not client.secret_hash or not hmac.compare_digest(hash_secret(presented), client.secret_hash):
            raise AuthenticationError("Invalid client credentials")
        return client


def _token_error(error: str, description: str, status: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


class WicketTokenHandler(TokenHandler):
    """The SDK token handler, plus a check that the token request's ``resource`` (RFC 8707)
    is the one the code or refresh token was issued for."""

    async def handle(self, request: Request) -> Response:
        provider: WicketProvider = self.provider  # type: ignore[assignment]
        form = await request.form()
        grant_type = form.get("grant_type")
        resource = form.get("resource")
        if grant_type == "authorization_code":
            value = form.get("code")
        elif grant_type == "refresh_token":
            value = form.get("refresh_token")
        else:
            value = None
        if isinstance(resource, str) and resource and isinstance(value, str):
            issued_for = provider.resource_for_grant(grant_type, value)  # type: ignore[arg-type]
            requested = provider.settings.resource(resource)
            if issued_for is not None and (requested is None or requested.url != issued_for):
                return _token_error("invalid_target", "resource does not match the authorization grant")
        return await super().handle(request)


class RevocationHandler:
    """RFC 7009 revocation. (The SDK's handler requires a client_secret field, which public
    clients do not have.)"""

    def __init__(self, provider: WicketProvider, authenticator: ClientAuthenticator):
        self.provider = provider
        self.authenticator = authenticator

    async def handle(self, request: Request) -> Response:
        try:
            client = await self.authenticator.authenticate_request(request)
        except AuthenticationError as e:
            return _token_error("invalid_client", e.message, 401)
        form = await request.form()
        token = form.get("token")
        if not isinstance(token, str) or not token:
            return _token_error("invalid_request", "token is required")
        hint = form.get("token_type_hint")
        loaders = [self.provider.load_access_token, lambda t: self.provider.load_refresh_token(client, t)]
        if hint == "refresh_token":
            loaders.reverse()
        for loader in loaders:
            found = await loader(token)
            if found is not None:
                if found.client_id == client.client_id:
                    await self.provider.revoke_token(found)
                break
        return Response(status_code=200, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


# ---- application ---------------------------------------------------------------------------


def build_metadata(settings: Settings) -> dict[str, Any]:
    auth_methods = ["none"]
    if settings.dcr_enabled:
        auth_methods += ["client_secret_post", "client_secret_basic"]
    metadata = OAuthMetadata(
        issuer=settings.issuer,
        authorization_endpoint=settings.endpoint("/authorize"),
        token_endpoint=settings.endpoint("/token"),
        registration_endpoint=settings.endpoint("/register") if settings.dcr_enabled else None,
        revocation_endpoint=settings.endpoint("/revoke"),
        revocation_endpoint_auth_methods_supported=auth_methods,
        scopes_supported=settings.all_scopes or None,
        response_types_supported=["code"],
        response_modes_supported=["query"],
        grant_types_supported=["authorization_code", "refresh_token"],
        token_endpoint_auth_methods_supported=auth_methods,
        code_challenge_methods_supported=["S256"],
        client_id_metadata_document_supported=True,
        authorization_response_iss_parameter_supported=True,
    )
    data = metadata.model_dump(mode="json", exclude_none=True)
    data["issuer"] = settings.issuer  # exactly as configured (no trailing slash added)
    data["jwks_uri"] = settings.endpoint("/jwks.json")
    return data


def create_app(
    settings: Settings,
    *,
    upstream_transport: httpx2.AsyncBaseTransport | None = None,
    cimd_transport: httpx2.AsyncBaseTransport | None = None,
    cimd_resolver: Resolver | None = None,
    migrate: bool = True,
) -> FastAPI:
    db = Database(settings.database_url)
    if migrate:
        db.migrate()
    keys = KeySet.load(
        settings.signing_key.get_secret_value() if settings.signing_key else None,
        settings.previous_signing_keys.get_secret_value() if settings.previous_signing_keys else None,
        settings.data_dir,
    )
    audit = Audit(db)
    cimd = CimdFetcher(settings, db, transport=cimd_transport, resolver=cimd_resolver)
    provider = WicketProvider(settings, db, keys, cimd, audit)

    oauth = OAuth()
    client_kwargs: dict[str, Any] = {"scope": settings.upstream_scopes, "code_challenge_method": "S256"}
    if upstream_transport is not None:
        client_kwargs["transport"] = upstream_transport
    oauth.register(
        name="upstream",
        client_id=settings.upstream_client_id,
        client_secret=settings.upstream_client_secret.get_secret_value(),
        server_metadata_url=settings.upstream_issuer.rstrip("/") + "/.well-known/openid-configuration",
        client_kwargs=client_kwargs,
    )

    app = FastAPI(title="wicket", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.db = db
    app.state.keys = keys
    app.state.provider = provider
    app.state.audit = audit

    p = settings.issuer_path
    metadata = build_metadata(settings)
    authenticator = HashedSecretAuthenticator(provider)

    async def metadata_endpoint(request: Request) -> Response:
        return JSONResponse(metadata, headers={"Cache-Control": "public, max-age=3600"})

    async def jwks_endpoint(request: Request) -> Response:
        return JSONResponse(keys.jwks(), headers={"Cache-Control": "public, max-age=300"})

    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    metadata_app = _cors(request_response(metadata_endpoint), ["GET", "OPTIONS"])
    routes = [
        # RFC 8414 §3.1: the well-known segment goes between host and the issuer's path.
        Route(f"/.well-known/oauth-authorization-server{p}", metadata_app, methods=["GET", "OPTIONS"]),
        Route(f"{p}/jwks.json", _cors(request_response(jwks_endpoint), ["GET", "OPTIONS"]), methods=["GET", "OPTIONS"]),
        Route(
            f"{p}/authorize",
            IssParameterMiddleware(_limited(request_response(AuthorizationHandler(provider).handle)), settings.issuer),
            methods=["GET", "POST"],
        ),
        Route(
            f"{p}/token",
            _cors(_limited(request_response(WicketTokenHandler(provider, authenticator).handle)), ["POST", "OPTIONS"]),
            methods=["POST", "OPTIONS"],
        ),
        Route(
            f"{p}/revoke",
            _cors(_limited(request_response(RevocationHandler(provider, authenticator).handle)), ["POST", "OPTIONS"]),
            methods=["POST", "OPTIONS"],
        ),
        Route(f"{p}/healthz", health, methods=["GET"]),
    ]
    if p:
        # Also serve the legacy suffix form, for clients that append to the issuer.
        routes.append(Route(f"{p}/.well-known/oauth-authorization-server", metadata_app, methods=["GET", "OPTIONS"]))
    if settings.dcr_enabled:
        registration = RegistrationHandler(provider, ClientRegistrationOptions(enabled=True))
        routes.append(
            Route(f"{p}/register", _cors(_limited(request_response(registration.handle)), ["POST", "OPTIONS"]), methods=["POST", "OPTIONS"])
        )
    app.router.routes.extend(routes)

    # ---- upstream login and consent -------------------------------------------------------

    def load_login(request_id: str | None) -> LoginRequest | None:
        if not request_id:
            return None
        with db.session() as s:
            row = s.get(LoginRequest, hash_secret(request_id))
            if row is None or row.expires_at < now() or row.completed_at is not None:
                return None
            return row

    def expired_page() -> HTMLResponse:
        return _page("error.html", 400, title="Sign-in expired", message="This sign-in request has expired or was already used. Start again from your app.")

    def finish(request: Request) -> None:
        request.session.pop(SESSION_REQUEST, None)
        request.session.pop(SESSION_CSRF, None)

    @app.get(f"{p}/login", include_in_schema=False)
    async def login(request: Request) -> Response:
        request_id = request.query_params.get("request")
        row = load_login(request_id)
        if row is None or row.subject is not None:
            return expired_page()
        request.session.clear()
        request.session[SESSION_REQUEST] = request_id
        try:
            return await oauth.upstream.authorize_redirect(request, settings.endpoint("/callback"))
        except (httpx2.HTTPError, OAuthError) as e:
            log.error("upstream identity provider unavailable: %s", type(e).__name__)
            return _page("error.html", 502, title="Sign-in unavailable", message="The identity provider could not be reached. Try again later.")

    @app.get(f"{p}/callback", include_in_schema=False)
    async def callback(request: Request) -> Response:
        request_id = request.session.get(SESSION_REQUEST)
        row = load_login(request_id)
        if row is None or row.subject is not None:
            finish(request)
            return expired_page()
        try:
            token = await oauth.upstream.authorize_access_token(request)
        except OAuthError as e:
            finish(request)
            if e.error == "access_denied":
                return RedirectResponse(provider.client_redirect(row.params, error="access_denied"), 303)
            log.warning("upstream login failed: %s", e.error)
            return _page("error.html", 400, title="Sign-in failed", message="The identity provider did not complete the sign-in.")
        except httpx2.HTTPError as e:
            finish(request)
            log.error("upstream token request failed: %s", type(e).__name__)
            return _page("error.html", 502, title="Sign-in unavailable", message="The identity provider could not be reached. Try again later.")

        claims = token.get("userinfo") or {}
        subject = claims.get("sub")
        email = claims.get("email")
        email_verified = claims.get("email_verified") is True
        if not subject:
            finish(request)
            return _page("error.html", 400, title="Sign-in failed", message="The identity provider returned no subject.")
        resource_url = row.params["resource"]
        config = settings.resource(resource_url)
        if config is None or not config.allows(subject, email, email_verified):
            finish(request)
            with db.session() as s:
                s.execute(update(LoginRequest).where(LoginRequest.id_hash == row.id_hash).values(completed_at=now()))
            audit.record("login_denied", client_id=row.client_id, subject=subject, resource=resource_url, ip=client_ip.get())
            return RedirectResponse(
                provider.client_redirect(row.params, error="access_denied", error_description="this account is not allowed to use this resource"),
                303,
            )
        with db.session() as s:
            s.execute(
                update(LoginRequest)
                .where(LoginRequest.id_hash == row.id_hash)
                .values(subject=subject, email=email if email_verified else None, name=claims.get("name"))
            )
        row.subject, row.email, row.name = subject, (email if email_verified else None), claims.get("name")

        client = await provider.get_client(row.client_id)
        if client is None:
            finish(request)
            return expired_page()
        client_host = (urlsplit(client.client_id).hostname or "").lower()
        if (
            client.kind == "cimd"
            and client_host in settings.consent_skip_client_hosts
            and not is_loopback_redirect(row.params["redirect_uri"])
        ):
            finish(request)
            return RedirectResponse(provider.issue_code(row), 303)
        request.session[SESSION_CSRF] = new_secret()
        return RedirectResponse(settings.endpoint("/consent"), 303)

    async def consent_context(request: Request) -> tuple[LoginRequest, WicketClient] | None:
        row = load_login(request.session.get(SESSION_REQUEST))
        if row is None or row.subject is None or not request.session.get(SESSION_CSRF):
            return None
        client = await provider.get_client(row.client_id)
        return (row, client) if client else None

    @app.get(f"{p}/consent", include_in_schema=False)
    async def consent_page(request: Request) -> Response:
        ctx = await consent_context(request)
        if ctx is None:
            return expired_page()
        row, client = ctx
        config = settings.resource(row.params["resource"])
        redirect = row.params["redirect_uri"]
        return _page(
            "consent.html",
            client_name=client.display_name,
            client_id=client.client_id,
            client_host=urlsplit(client.client_id).hostname,
            redirect_host=urlsplit(redirect).hostname,
            loopback=is_loopback_redirect(redirect),
            resource_name=config.display_name if config else row.params["resource"],
            resource_url=row.params["resource"],
            scopes=row.params["scopes"],
            user=row.email or row.name or row.subject,
            csrf=request.session[SESSION_CSRF],
            action=settings.endpoint("/consent"),
        )

    @app.post(f"{p}/consent", include_in_schema=False)
    async def consent_submit(request: Request) -> Response:
        form = await request.form()
        ctx = await consent_context(request)
        expected = request.session.get(SESSION_CSRF)
        submitted = form.get("csrf")
        if ctx is None:
            finish(request)
            return expired_page()
        if not isinstance(submitted, str) or not expected or not hmac.compare_digest(submitted, expected):
            return _page("error.html", 403, title="Request refused", message="The consent form was not valid. Start again from your app.")
        row, _client = ctx
        finish(request)
        if form.get("decision") == "allow":
            return RedirectResponse(provider.issue_code(row), 303)
        with db.session() as s:
            s.execute(update(LoginRequest).where(LoginRequest.id_hash == row.id_hash).values(completed_at=now()))
        audit.record("consent_denied", client_id=row.client_id, subject=row.subject, resource=row.params["resource"], ip=client_ip.get())
        return RedirectResponse(provider.client_redirect(row.params, error="access_denied"), 303)

    # Middleware, outermost last.
    limits = {f"{p}/authorize": settings.rate_limit_authorize, f"{p}/token": settings.rate_limit_token, f"{p}/revoke": settings.rate_limit_token}
    if settings.dcr_enabled:
        limits[f"{p}/register"] = settings.rate_limit_register
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key.get_secret_value(),
        session_cookie="wicket_session",
        max_age=settings.login_request_ttl,
        same_site="lax",
        https_only=settings.issuer.startswith("https://"),
        path=p or "/",
    )
    app.add_middleware(RateLimitMiddleware, limits=limits)
    app.add_middleware(RequestContextMiddleware)
    return app
