"""Verify a Gatehouse access token in a Python resource server (Cairn, scrape-bot, ...).

    pip install "pyjwt[crypto]"

    from check_token import GatehouseVerifier
    verify = GatehouseVerifier("https://auth.example.com", "https://api.example.com/mcp")
    claims = verify(request.headers["Authorization"].removeprefix("Bearer "))

The checks are the ones Gatehouse's contract asks for: RS256 only, typ at+jwt, the exact
issuer, an exact audience match (a token for another resource is refused), exp/nbf, and a
JWKS that is refetched when an unknown kid appears (key rotation).
"""

import jwt  # PyJWT


class InvalidToken(Exception):
    pass


class GatehouseVerifier:
    def __init__(self, issuer: str, audience: str, jwks_url: str | None = None, leeway: int = 30):
        self.issuer = issuer
        self.audience = audience
        self.leeway = leeway
        self.jwks = jwt.PyJWKClient(jwks_url or issuer.rstrip("/") + "/jwks.json", cache_keys=True, lifespan=3600)

    def __call__(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("typ", "").lower() not in ("at+jwt", "application/at+jwt"):
                raise InvalidToken("not an access token")
            key = self.jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except (jwt.PyJWTError, KeyError) as e:
            raise InvalidToken(str(e)) from e
        return claims


def www_authenticate(resource_metadata_url: str, error: str | None = None) -> str:
    """The WWW-Authenticate value for a 401, pointing MCP clients at the PRM document."""
    parts = [f'resource_metadata="{resource_metadata_url}"']
    if error:
        parts.append(f'error="{error}"')
    return "Bearer " + ", ".join(parts)
