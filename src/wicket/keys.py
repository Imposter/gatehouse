"""RS256 signing keys, the published JWKS, and access-token JWTs (RFC 9068 profile)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ALG = "RS256"
ACCESS_TOKEN_TYP = "at+jwt"


def generate_private_key_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _b64(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _thumbprint(pub: rsa.RSAPublicKey) -> str:
    """RFC 7638 JWK thumbprint, used as the `kid`."""
    nums = pub.public_numbers()
    canonical = json.dumps({"e": _b64(nums.e), "kty": "RSA", "n": _b64(nums.n)}, separators=(",", ":"))
    return base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()


def _split_pems(blob: str) -> list[bytes]:
    pems, current = [], []
    for line in blob.splitlines():
        if line.startswith("-----BEGIN"):
            current = [line]
        elif current:
            current.append(line)
            if line.startswith("-----END"):
                pems.append("\n".join(current).encode())
                current = []
    return pems


def _load_public(pem: bytes) -> rsa.RSAPublicKey:
    if b"PRIVATE KEY" in pem:
        priv = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise ValueError("only RSA keys are supported")
        return priv.public_key()
    pub = serialization.load_pem_public_key(pem)
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError("only RSA keys are supported")
    return pub


@dataclass
class KeySet:
    private_key: rsa.RSAPrivateKey
    kid: str
    public_keys: dict[str, rsa.RSAPublicKey]

    @classmethod
    def load(cls, signing_key_pem: str | None, previous_pems: str | None, data_dir: Path) -> KeySet:
        if signing_key_pem:
            pem = signing_key_pem.encode()
        else:
            path = data_dir / "signing-key.pem"
            if not path.exists():
                data_dir.mkdir(parents=True, exist_ok=True)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(generate_private_key_pem())
            pem = path.read_bytes()
        priv = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise ValueError("the signing key must be an RSA private key")
        kid = _thumbprint(priv.public_key())
        public = {kid: priv.public_key()}
        for extra in _split_pems(previous_pems or ""):
            pub = _load_public(extra)
            public.setdefault(_thumbprint(pub), pub)
        return cls(priv, kid, public)

    def jwks(self) -> dict[str, Any]:
        keys = []
        for kid, pub in self.public_keys.items():
            jwk = RSAAlgorithm.to_jwk(pub, as_dict=True)
            jwk.update({"kid": kid, "use": "sig", "alg": ALG})
            keys.append(jwk)
        return {"keys": keys}

    def sign(self, claims: dict[str, Any]) -> str:
        return jwt.encode(claims, self.private_key, algorithm=ALG, headers={"kid": self.kid, "typ": ACCESS_TOKEN_TYP})

    def verify(self, token: str, issuer: str) -> dict[str, Any] | None:
        """Verify one of our own access tokens. Audience is checked by the caller."""
        try:
            header = jwt.get_unverified_header(token)
            key = self.public_keys.get(header.get("kid", ""))
            if key is None or header.get("alg") != ALG:
                return None
            return jwt.decode(
                token,
                key,
                algorithms=[ALG],
                issuer=issuer,
                options={"verify_aud": False, "require": ["exp", "iat", "iss", "sub", "aud", "client_id"]},
            )
        except jwt.PyJWTError:
            return None
