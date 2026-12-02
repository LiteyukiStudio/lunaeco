from __future__ import annotations

import hashlib
import hmac
import time

from fastapi import HTTPException, Request, status

HEADER_TIMESTAMP = "X-Luna-Timestamp"
HEADER_SIGNATURE = "X-Luna-Signature"


def sign_request(
    secret: str,
    timestamp: int,
    method: str,
    request_uri: str,
    raw_body: bytes,
) -> str:
    mac = hmac.new(secret.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(str(timestamp).encode("utf-8"))
    mac.update(b".")
    mac.update(method.strip().upper().encode("utf-8"))
    mac.update(b".")
    mac.update(request_uri.encode("utf-8"))
    mac.update(b".")
    mac.update(raw_body)
    return "sha256=" + mac.hexdigest()


async def verify_luna_signature(
    request: Request,
    signing_secret: str,
    max_skew_seconds: int = 300,
    now_ts: int | None = None,
) -> bytes:
    raw_body = await request.body()
    secret = signing_secret.strip()
    if not secret:
        return raw_body

    ts_header = request.headers.get(HEADER_TIMESTAMP, "").strip()
    sig_header = request.headers.get(HEADER_SIGNATURE, "").strip()
    if not ts_header or not sig_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing signature headers",
        )
    try:
        ts = int(ts_header)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid timestamp header",
        ) from exc

    current = int(time.time()) if now_ts is None else now_ts
    if abs(current - ts) > max_skew_seconds:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="signature timestamp outside allowed window",
        )

    request_uri = request.url.path
    if request.url.query:
        request_uri = f"{request_uri}?{request.url.query}"

    expected = sign_request(secret, ts, request.method, request_uri, raw_body)
    if not hmac.compare_digest(sig_header.lower(), expected.lower()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid signature",
        )
    return raw_body
