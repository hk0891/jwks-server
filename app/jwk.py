from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric import rsa


def _b64url_uint(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def public_jwk_from_private(private_key: rsa.RSAPrivateKey, kid: str) -> dict:
    pub = private_key.public_key()
    numbers = pub.public_numbers()

    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url_uint(numbers.n),
        "e": _b64url_uint(numbers.e),
    }
