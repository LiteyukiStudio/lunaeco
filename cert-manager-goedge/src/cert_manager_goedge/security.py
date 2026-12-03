from __future__ import annotations

import hashlib
import hmac
import time

from fastapi import Request, status

HEADER_TIMESTAMP = "X-Luna-Timestamp"
HEADER_SIGNATURE = "X-Luna-Signature"


class AuthError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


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


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise AuthError(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                "payload_too_large",
                f"request body exceeds limit of {max_bytes} bytes",
            )
        chunks.append(chunk)
    return b"".join(chunks)


async def verify_luna_signature(
    request: Request,
    signing_secret: str,
    *,
    allow_insecure_no_auth: bool = False,
    max_skew_seconds: int = 300,
    max_body_bytes: int = 262144,
    now_ts: int | None = None,
) -> bytes:
    secret = signing_secret.strip()
    if not secret:
        if allow_insecure_no_auth:
            return await _read_bounded_body(request, max_body_bytes)
        raise AuthError(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "bridge_signing_secret_missing",
            "LUNA_SIGNING_SECRET is not configured",
        )

    # Validate headers and timestamp BEFORE reading the request body.
    ts_header = request.headers.get(HEADER_TIMESTAMP, "").strip()
    sig_header = request.headers.get(HEADER_SIGNATURE, "").strip()
    if not ts_header or not sig_header:
        raise AuthError(
            status.HTTP_401_UNAUTHORIZED,
            "missing_signature_headers",
            "missing signature headers",
        )
    try:
        ts = int(ts_header)
    except ValueError as exc:
        raise AuthError(
            status.HTTP_401_UNAUTHORIZED,
            "invalid_timestamp",
            "invalid timestamp header",
        ) from exc

    current = int(time.time()) if now_ts is None else now_ts
    if abs(current - ts) > max_skew_seconds:
        raise AuthError(
            status.HTTP_401_UNAUTHORIZED,
            "timestamp_out_of_window",
            "signature timestamp outside allowed window",
        )

    raw_body = await _read_bounded_body(request, max_body_bytes)

    request_uri = request.url.path
    if request.url.query:
        request_uri = f"{request_uri}?{request.url.query}"

    expected = sign_request(secret, ts, request.method, request_uri, raw_body)
    if not hmac.compare_digest(sig_header.lower(), expected.lower()):
        raise AuthError(
            status.HTTP_401_UNAUTHORIZED,
            "invalid_signature",
            "invalid signature",
        )
    return raw_body
