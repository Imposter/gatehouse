"""Settings, read from environment variables prefixed ``WICKET_``.

Every setting can also be read from a file: ``WICKET_<NAME>_FILE=/run/secrets/x`` reads the
value from that file (trailing newline stripped). This is meant for Docker secrets, and works
for structured settings too (``WICKET_RESOURCES_FILE`` pointing at a JSON file).
"""

from __future__ import annotations

import os
from functools import cached_property
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings, EnvSettingsSource, PydanticBaseSettingsSource, SettingsConfigDict

ENV_PREFIX = "WICKET_"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]", "::1"})


def canonical_url(url: str) -> str:
    """Lowercase scheme and host, drop a trailing slash; refuse fragments, queries and userinfo."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"not an absolute http(s) URL: {url!r}")
    if parts.fragment or parts.query or parts.username or parts.password:
        raise ValueError(f"URL must not have a query, fragment or userinfo: {url!r}")
    netloc = parts.hostname.lower()
    if ":" in netloc:  # IPv6 literal
        netloc = f"[{netloc}]"
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    path = parts.path.rstrip("/")
    return f"{parts.scheme.lower()}://{netloc}{path}"


class ResourceConfig(BaseModel):
    """One protected MCP server (an RFC 8707 resource). ``url`` becomes the tokens' ``aud``."""

    url: str
    name: str | None = None
    scopes: list[str] = Field(default_factory=list)
    allowed_emails: list[str] = Field(default_factory=list)
    allowed_subjects: list[str] = Field(default_factory=list)
    # Explicit opt-in to let any user who can sign in upstream get a token.
    allow_any_user: bool = False

    @field_validator("url")
    @classmethod
    def _canonical(cls, v: str) -> str:
        url = canonical_url(v)
        if not url.startswith("https://") and urlsplit(url).hostname not in LOOPBACK_HOSTS:
            raise ValueError("resource URLs must be https (http is allowed for localhost only)")
        return url

    @field_validator("allowed_emails")
    @classmethod
    def _lower(cls, v: list[str]) -> list[str]:
        return [e.strip().lower() for e in v if e.strip()]

    @model_validator(mode="after")
    def _has_policy(self) -> ResourceConfig:
        if not (self.allowed_emails or self.allowed_subjects or self.allow_any_user):
            raise ValueError(
                f"resource {self.url}: set allowed_emails and/or allowed_subjects (or allow_any_user: true)"
            )
        return self

    def allows(self, subject: str, email: str | None, email_verified: bool) -> bool:
        if self.allow_any_user:
            return True
        if subject in self.allowed_subjects:
            return True
        return bool(email and email_verified and email.lower() in self.allowed_emails)

    @property
    def display_name(self) -> str:
        return self.name or self.url


class _FileEnvSource(EnvSettingsSource):
    """Env source that also honours ``WICKET_<NAME>_FILE``; the plain variable wins if both are set."""

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        value, key, is_complex = super().get_field_value(field, field_name)
        if value is None:
            path = os.environ.get(f"{ENV_PREFIX}{field_name.upper()}_FILE")
            if path:
                value = Path(path).read_text().rstrip("\n")
                key = f"{ENV_PREFIX}{field_name.upper()}_FILE"
        return value, key, is_complex


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix=ENV_PREFIX, env_file=".env", extra="ignore")

    # The public URL of this server. It is the `iss` of every token, exactly as written here.
    issuer: str
    # Signs the short-lived login/consent session cookie.
    secret_key: SecretStr
    database_url: str = "sqlite:///./data/wicket.db"
    data_dir: Path = Path("./data")
    # PEM RSA private key. If unset, one is generated in data_dir/signing-key.pem on first start.
    signing_key: SecretStr | None = None
    # Extra PEM public or private keys to keep publishing in the JWKS after a rotation.
    previous_signing_keys: SecretStr | None = None

    # Upstream identity provider (OIDC). Login always happens there.
    upstream_issuer: str
    upstream_client_id: str
    upstream_client_secret: SecretStr
    upstream_scopes: str = "openid email profile"

    resources: list[ResourceConfig] = Field(default_factory=list)

    access_token_ttl: int = 600
    refresh_token_sliding_ttl: int = 14 * 24 * 3600
    refresh_token_absolute_ttl: int = 90 * 24 * 3600
    authorization_code_ttl: int = 120
    login_request_ttl: int = 600

    # Client ID Metadata Documents: client_id URLs may only be fetched from these hosts.
    cimd_allowed_hosts: list[str] = Field(default_factory=lambda: ["claude.ai"])
    # https redirect hosts accepted in a metadata document besides the client_id's own host.
    cimd_redirect_hosts: list[str] = Field(default_factory=list)
    cimd_allow_loopback_redirects: bool = True
    cimd_max_bytes: int = 16 * 1024
    cimd_timeout: float = 5.0
    cimd_cache_min_ttl: int = 300
    cimd_cache_max_ttl: int = 24 * 3600
    cimd_negative_cache_ttl: int = 60

    # Consent is skipped for CIMD clients from these hosts, when the redirect URI is https.
    consent_skip_client_hosts: list[str] = Field(default_factory=lambda: ["claude.ai"])

    # RFC 7591 Dynamic Client Registration: off by default.
    dcr_enabled: bool = False
    dcr_redirect_hosts: list[str] = Field(default_factory=lambda: ["claude.ai", "claude.com"])
    dcr_allow_loopback_redirects: bool = True
    dcr_max_clients: int = 50

    # Requests per minute per client IP. Put uvicorn's --proxy-headers behind a reverse proxy.
    rate_limit_authorize: int = 30
    rate_limit_token: int = 60
    rate_limit_register: int = 10

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (init_settings, _FileEnvSource(settings_cls), dotenv_settings)

    @field_validator("issuer")
    @classmethod
    def _issuer(cls, v: str) -> str:
        url = canonical_url(v)
        if not url.startswith("https://") and urlsplit(url).hostname not in LOOPBACK_HOSTS:
            raise ValueError("issuer must be https (http is allowed for localhost only)")
        return url

    @field_validator("cimd_allowed_hosts", "cimd_redirect_hosts", "consent_skip_client_hosts", "dcr_redirect_hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        return [h.strip().lower() for h in v if h.strip()]

    @model_validator(mode="after")
    def _check(self) -> Settings:
        urls = [r.url for r in self.resources]
        if len(urls) != len(set(urls)):
            raise ValueError("duplicate resource URLs")
        if self.refresh_token_sliding_ttl > self.refresh_token_absolute_ttl:
            raise ValueError("refresh_token_sliding_ttl must not exceed refresh_token_absolute_ttl")
        return self

    @cached_property
    def issuer_path(self) -> str:
        return urlsplit(self.issuer).path

    def endpoint(self, path: str) -> str:
        return self.issuer + path

    def resource(self, url: str | None) -> ResourceConfig | None:
        if not url:
            return None
        try:
            key = canonical_url(url)
        except ValueError:
            return None
        return next((r for r in self.resources if r.url == key), None)

    @property
    def all_scopes(self) -> list[str]:
        seen: dict[str, None] = {}
        for r in self.resources:
            for s in r.scopes:
                seen[s] = None
        return list(seen)
