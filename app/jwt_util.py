from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def issue_jwt_rs256(
    private_key: rsa.RSAPrivateKey,
    kid: str,
    exp: datetime,
    subject: str = "user",
    issuer: str = "jwks-server",
    audience: str = "jwks-client",
) -> str:
    """
    Returns a JWT signed with RS256 and includes 'kid' in the header.
    exp must be timezone-aware UTC datetime.
    """
    now = datetime.now(timezone.utc)

    payload: dict[str, Any] = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }

    headers = {"kid": kid, "alg": "RS256", "typ": "JWT"}

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    token = jwt.encode(payload, pem, algorithm="RS256", headers=headers)
    return token
