"""Verify a Gatehouse back-channel logout token in a Python web app.

    pip install "pyjwt[crypto]"

    from logout_token import LogoutTokenVerifier, InvalidLogoutToken
    verify = LogoutTokenVerifier("https://auth.example.com", client_id="cairn")

    @app.post("/auth/backchannel-logout")           # the client's backchannel_logout_uri
    def backchannel_logout():
        try:
            claims = verify(request.form["logout_token"])
        except (KeyError, InvalidLogoutToken):
            return {"error": "invalid_request"}, 400, {"Cache-Control": "no-store"}
        if claims.get("sid"):
            end_session_with_sid(claims["sid"])     # the sid from the ID token at sign-in
        else:
            end_all_sessions_of(claims["sub"])
        return "", 200, {"Cache-Control": "no-store"}

The checks are those of OpenID Connect Back-Channel Logout 1.0, section 2.6: an asymmetric
alg that matches the key, typ logout+jwt, the exact issuer, aud equal to the client_id,
iat and exp, the back-channel logout event, a sub or sid, and no nonce. Answer 200 when
the session is ended, 400 for a bad token, and 5xx if ending it failed (Gatehouse retries).
"""

import time

import jwt  # PyJWT

LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

# Every asymmetric algorithm Gatehouse can sign with. Never HS* or "none".
ALGORITHMS = {"ES256", "ES384", "ES512", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}


class InvalidLogoutToken(Exception):
    pass


class LogoutTokenVerifier:
    def __init__(self, issuer: str, client_id: str, jwks_url: str | None = None, leeway: int = 30, max_age: int = 600):
        self.issuer = issuer
        self.client_id = client_id
        self.leeway = leeway
        self.max_age = max_age
        self.jwks = jwt.PyJWKClient(jwks_url or issuer.rstrip("/") + "/jwks.json", cache_keys=True, lifespan=3600)

    def __call__(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("typ", "").lower() not in ("logout+jwt", "application/logout+jwt"):
                raise InvalidLogoutToken("not a logout token")
            key = self.jwks.get_signing_key_from_jwt(token)
            if header.get("alg") not in ALGORITHMS or key.algorithm_name != header.get("alg"):
                raise InvalidLogoutToken("unexpected signing algorithm")
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[header["alg"]],
                issuer=self.issuer,
                audience=self.client_id,
                leeway=self.leeway,
                options={"require": ["iss", "aud", "iat", "exp", "jti"]},
            )
        except (jwt.PyJWTError, KeyError) as e:
            raise InvalidLogoutToken(str(e)) from e
        if claims["iat"] < time.time() - self.max_age:
            raise InvalidLogoutToken("issued too long ago")
        events = claims.get("events")
        if not isinstance(events, dict) or not isinstance(events.get(LOGOUT_EVENT), dict):
            raise InvalidLogoutToken("no back-channel logout event")
        if "nonce" in claims:
            raise InvalidLogoutToken("a logout token has no nonce")
        if not claims.get("sub") and not claims.get("sid"):
            raise InvalidLogoutToken("neither sub nor sid")
        return claims
