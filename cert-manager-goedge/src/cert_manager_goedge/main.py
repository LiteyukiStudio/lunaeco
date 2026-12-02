from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .config import Settings
from .models import BatchStatusResponse, DomainTLSEventPayload, DomainTLSEventResponse
from .providers.base import CertProvider, ProviderError
from .providers.goedge import GoEdgeProvider
from .providers.goedge_web import GoEdgeWebProvider
from .security import verify_luna_signature
from .service import DNSVerificationFailedError, ExternalCertBridgeService

logger = logging.getLogger(__name__)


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
    active_provider = provider or build_provider(cfg)
    bridge = ExternalCertBridgeService(cfg, active_provider)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        await active_provider.close()

    app = FastAPI(
        title="cert-manager-goedge",
        version="0.1.0",
        lifespan=lifespan,
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/events/domain-tls", response_model=DomainTLSEventResponse)
    async def handle_domain_tls_event(request: Request) -> JSONResponse:
        raw_body = await verify_luna_signature(
            request,
            cfg.luna_signing_secret,
            max_skew_seconds=cfg.luna_timestamp_skew_seconds,
        )
        try:
            payload = DomainTLSEventPayload.model_validate(json.loads(raw_body or b"{}"))
        except (json.JSONDecodeError, ValidationError) as exc:
            raise HTTPException(status_code=400, detail=f"invalid payload: {exc}") from exc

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
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ProviderError as exc:
            logger.warning("Upstream provider error on event %s: %s", payload.eventId, exc)
            return JSONResponse(
                status_code=502,
                content={"code": "provider_unavailable", "message": "upstream certificate provider error"},
            )

        return JSONResponse(status_code=status_code, content=result.model_dump(mode="json"))

    @app.get("/v1/certificates/status", response_model=BatchStatusResponse)
    async def observe_certificate_status(
        request: Request,
        response: Response,
        domains: str = Query(default=""),
    ) -> BatchStatusResponse:
        await verify_luna_signature(
            request,
            cfg.luna_signing_secret,
            max_skew_seconds=cfg.luna_timestamp_skew_seconds,
        )
        response.headers["Cache-Control"] = "no-store"
        domain_list = [d.strip() for d in domains.split(",") if d.strip()]
        try:
            return await bridge.observe_statuses(domain_list)
        except ProviderError as exc:
            logger.warning("Upstream provider error on status query: %s", exc)
            raise HTTPException(status_code=502, detail="upstream certificate provider error") from exc

    return app


app = create_app()
