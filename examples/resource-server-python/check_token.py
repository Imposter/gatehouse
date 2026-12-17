"""Verify a Gatehouse access token in a Python resource server (Cairn, scrape-bot, ...).

    pip install "pyjwt[crypto]"

    from check_token import GatehouseVerifier
    verify = GatehouseVerifier("https://auth.example.com", "https://api.example.com/notes")
    claims = verify(request.headers["Authorization"].removeprefix("Bearer "))

The checks are the ones Gatehouse's contract asks for: an asymmetric alg that matches the key (ES256 by default), typ at+jwt, the exact
issuer, an exact audience match (a token for another resource is refused), exp/nbf, and a
JWKS that is refetched when an unknown kid appears (key rotation).
"""

import jwt  # PyJWT


# Every asymmetric algorithm Gatehouse can sign with. Never HS* or "none".
ALGORITHMS = {"ES256", "ES384", "ES512", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}

class InvalidToken(Exception):
    pass


class GatehouseVerifier:
    def __init__(self, issuer: str, audience: str, jwks_url: str | None = None, leeway: int = 30,
                 accept_client_tokens: bool = False):
        self.issuer = issuer
        self.audience = audience
        self.leeway = leeway
        # Tokens a client got for itself (client credentials) have no user: their sub is the
        # client_id. Refused unless asked for, so code that reads sub as a user ID never
        # sees a client there.
        self.accept_client_tokens = accept_client_tokens
        self.jwks = jwt.PyJWKClient(jwks_url or issuer.rstrip("/") + "/jwks.json", cache_keys=True, lifespan=3600)

    def __call__(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("typ", "").lower() not in ("at+jwt", "application/at+jwt"):
                raise InvalidToken("not an access token")
            key = self.jwks.get_signing_key_from_jwt(token)
            # The token's alg must be the one its key was made for (no algorithm confusion).
            if header.get("alg") not in ALGORITHMS or key.algorithm_name != header.get("alg"):
                raise InvalidToken("unexpected signing algorithm")
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[header["alg"]],
                issuer=self.issuer,
                audience=self.audience,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except (jwt.PyJWTError, KeyError) as e:
            raise InvalidToken(str(e)) from e
        if not claims.get("grant_id") and claims.get("sub") == claims.get("client_id") and not self.accept_client_tokens:
            raise InvalidToken("a client's own token, without a user")
        # A token with cnf is bound to a TLS client certificate (RFC 8705): compare
        # claims["cnf"]["x5t#S256"] with the base64url SHA-256 of the certificate presented.
        if (claims.get("cnf") or {}).get("jkt"):
            # Bound to a DPoP key (RFC 9449): only good with a DPoP proof of that key, which
            # this example doesn't check (the Go verifier does), so it refuses the token.
            raise InvalidToken("a DPoP-bound token, and DPoP proofs aren't checked here")
        return claims


def www_authenticate(resource_metadata_url: str, error: str | None = None) -> str:
    """The WWW-Authenticate value for a 401, pointing clients at the PRM document."""
    parts = [f'resource_metadata="{resource_metadata_url}"']
    if error:
        parts.append(f'error="{error}"')
    return "Bearer " + ", ".join(parts)
