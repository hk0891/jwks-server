from __future__ import annotations

import jwt
from fastapi.testclient import TestClient

from app.main import app, keystore

client = TestClient(app)


def test_jwks_only_unexpired_keys() -> None:
    r = client.get("/jwks")
    assert r.status_code == 200
    body = r.json()
    assert "keys" in body
    kids = [k["kid"] for k in body["keys"]]

    assert keystore.get_active_record().kid in kids
    assert keystore.get_expired_record().kid not in kids


def test_auth_returns_valid_unexpired_jwt_with_kid() -> None:
    r = client.post("/auth")
    assert r.status_code == 200
    token = r.json()["token"]

    header = jwt.get_unverified_header(token)
    assert "kid" in header
    assert header["kid"] == keystore.get_active_record().kid

    payload = jwt.decode(token, options={"verify_signature": False})
    assert payload["exp"] > payload["iat"]


def test_auth_expired_query_param_uses_expired_key_and_expired_exp() -> None:
    r = client.post("/auth?expired")
    assert r.status_code == 200
    token = r.json()["token"]

    header = jwt.get_unverified_header(token)
    assert header["kid"] == keystore.get_expired_record().kid

    payload = jwt.decode(token, options={"verify_signature": False})
    assert payload["exp"] <= payload["iat"] or payload["exp"] < payload["iat"] + 5


def test_http_methods() -> None:
    r = client.get("/auth")
    assert r.status_code == 405

    r = client.post("/jwks")
    assert r.status_code == 405
