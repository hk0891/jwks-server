from __future__ import annotations

from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.jwk import public_jwk_from_private
from app.jwt_util import issue_jwt_rs256
from app.keystore import KeyStore

app = FastAPI(title="JWKS Server", version="1.0.0")

keystore = KeyStore()


@app.get("/jwks")
def jwks() -> dict:
    """
    JWKS endpoint that only serves UNEXPIRED public keys.
    """
    keys = []
    for kr in keystore.get_unexpired_records():
        keys.append(public_jwk_from_private(kr.private_key, kr.kid))
    return {"keys": keys}


@app.post("/auth")
async def auth(request: Request) -> JSONResponse:
    """
    POST /auth
    - No auth checks needed (mocked).
    - Returns an unexpired, signed JWT by default.
    - If query param 'expired' is present, returns a JWT signed with expired key
      and with an expired exp.
    """
    expired_requested = "expired" in request.query_params

    if expired_requested:
        kr = keystore.get_expired_record()
        exp = kr.expires_at  # already expired
    else:
        kr = keystore.get_active_record()
        exp = kr.expires_at  # unexpired

    token = issue_jwt_rs256(private_key=kr.private_key, kid=kr.kid, exp=exp)

    return JSONResponse(status_code=200, content={"token": token})


@app.get("/health")
def health() -> dict:
    return {"ok": True, "time": int(datetime.now(timezone.utc).timestamp())}
