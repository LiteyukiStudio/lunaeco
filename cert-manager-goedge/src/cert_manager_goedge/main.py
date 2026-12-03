from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .config import Settings
from .models import BatchStatusResponse, DomainTLSEventPayload, DomainTLSEventResponse
from .providers.base import CertProvider, ProviderError
from .providers.goedge import GoEdgeProvider
from .providers.goedge_web import GoEdgeWebProvider
from .security import AuthError, verify_luna_signature
from .service import DNSVerificationFailedError, ExternalCertBridgeService

logger = logging.getLogger(__name__)


def _error_response(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"code": code, "message": message})


def build_provider(settings: Settings) -> CertProvider:
    kind = settings.cert_provider.strip().lower()
    if kind == "goedge":
        return GoEdgeProvider(settings)
    if kind == "goedge_web":
        return GoEdgeWebProvider(settings)
    raise ValueError(f"Unsupported cert provider: {settings.cert_provider}")


def create_app(
    settings: Settings | None = None,
    provider: CertProvider | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    logging.basicConfig(level=getattr(logging, cfg.log_level.upper(), logging.INFO))
    # Prevent DEBUG log level from dumping auth cookies/tokens in httpx/httpcore traces.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    active_provider = provider or build_provider(cfg)
    bridge = ExternalCertBridgeService(cfg, active_provider)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if not cfg.luna_signing_secret.strip() and not cfg.allow_insecure_no_auth:
            logger.error("LUNA_SIGNING_SECRET is empty; all signed endpoints will reject requests (fail-closed)")
        yield
        await active_provider.close()

    app = FastAPI(
        title="cert-manager-goedge",
        version="0.2.0",
        lifespan=lifespan,
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        try:
            await active_provider.ping()
        except ProviderError as exc:
            logger.warning("Readiness probe failed: %s", exc)
            return _error_response(503, "provider_unavailable", "upstream certificate provider unreachable")
        return JSONResponse(status_code=200, content={"status": "ready"})

    @app.post("/v1/events/domain-tls", response_model=DomainTLSEventResponse)
    async def handle_domain_tls_event(request: Request) -> JSONResponse:
        try:
            raw_body = await verify_luna_signature(
                request,
                cfg.luna_signing_secret,
                allow_insecure_no_auth=cfg.allow_insecure_no_auth,
                max_skew_seconds=cfg.luna_timestamp_skew_seconds,
                max_body_bytes=cfg.max_request_body_bytes,
            )
        except AuthError as exc:
            return _error_response(exc.status_code, exc.code, exc.message)

        try:
            payload = DomainTLSEventPayload.model_validate(json.loads(raw_body or b"{}"))
        except (json.JSONDecodeError, ValidationError) as exc:
            return _error_response(400, "invalid_payload", f"invalid payload: {exc}")

        if len(payload.domains) > cfg.max_domains_per_request or len(payload.removedDomains) > cfg.max_domains_per_request:
            return _error_response(
                400,
                "too_many_domains",
                f"domains exceed maximum limit of {cfg.max_domains_per_request}",
            )

        try:
            status_code, result = await bridge.handle_event(payload)
        except DNSVerificationFailedError as exc:
            return JSONResponse(
                status_code=422,
                content={
                    "code": "dns_verification_failed",
                    "message": "domain DNS verification failed",
                    "domains": [d.model_dump(mode="json") for d in exc.domains],
                },
            )
        except ValueError as exc:
            return _error_response(400, "invalid_request", str(exc))
        except ProviderError as exc:
            logger.warning("Upstream provider error on event %s: %s", payload.eventId, exc)
            return _error_response(502, "provider_unavailable", "upstream certificate provider error")

        return JSONResponse(status_code=status_code, content=result.model_dump(mode="json"))

    @app.get("/v1/certificates/status", response_model=BatchStatusResponse)
    async def observe_certificate_status(
        request: Request,
        response: Response,
        domains: str = Query(default=""),
    ) -> Response:
        try:
            await verify_luna_signature(
                request,
                cfg.luna_signing_secret,
                allow_insecure_no_auth=cfg.allow_insecure_no_auth,
                max_skew_seconds=cfg.luna_timestamp_skew_seconds,
                max_body_bytes=cfg.max_request_body_bytes,
            )
        except AuthError as exc:
            return _error_response(exc.status_code, exc.code, exc.message)

        response.headers["Cache-Control"] = "no-store"
        domain_list = [d.strip() for d in domains.split(",") if d.strip()]
        if len(domain_list) > cfg.max_domains_per_request:
            return _error_response(
                400,
                "too_many_domains",
                f"domains exceed maximum limit of {cfg.max_domains_per_request}",
            )
        try:
            result = await bridge.observe_statuses(domain_list)
        except ProviderError as exc:
            logger.warning("Upstream provider error on status query: %s", exc)
            return _error_response(502, "provider_unavailable", "upstream certificate provider error")

        return JSONResponse(
            status_code=200,
            content=result.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_app()
