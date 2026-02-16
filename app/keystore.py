from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass(frozen=True)
class KeyRecord:
    kid: str
    private_key: rsa.RSAPrivateKey
    expires_at: datetime  # timezone-aware UTC


class KeyStore:
    """
    Simple in-memory key store.
    Generates:
      - one active key (expires in the future)
      - one expired key (expires in the past)
    """

    def __init__(self) -> None:
        self._keys: dict[str, KeyRecord] = {}

        now = datetime.now(timezone.utc)

        # Active key (valid for 1 hour)
        self._active_kid = self._generate_key(expires_at=now + timedelta(hours=1))

        # Expired key (expired 1 hour ago)
        self._expired_kid = self._generate_key(expires_at=now - timedelta(hours=1))

    def _generate_key(self, expires_at: datetime) -> str:
        kid = str(uuid.uuid4())
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._keys[kid] = KeyRecord(kid=kid, private_key=priv, expires_at=expires_at)
        return kid

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def get_active_record(self) -> KeyRecord:
        return self._keys[self._active_kid]

    def get_expired_record(self) -> KeyRecord:
        return self._keys[self._expired_kid]

    def get_record(self, kid: str) -> KeyRecord | None:
        return self._keys.get(kid)

    def get_unexpired_records(self) -> list[KeyRecord]:
        now = self._now()
        return [kr for kr in self._keys.values() if kr.expires_at > now]
