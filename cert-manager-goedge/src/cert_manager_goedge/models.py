from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

EventType = Literal["domain.tls.requested", "domain.tls.removed"]
CertStatusValue = Literal[
    "ready",
    "pending",
    "not-configured",
    "degraded",
    "expired",
    "failed",
    "unavailable",
]


class DomainTLSEventPayload(BaseModel):
    eventId: str = ""
    eventType: EventType
    idempotencyKey: str = ""
    occurredAt: datetime | None = None
    clusterId: str = ""
    projectId: str = ""
    applicationId: str = ""
    routeId: str = ""
    domains: list[str] = Field(default_factory=list, max_length=200)
    removedDomains: list[str] = Field(default_factory=list, max_length=200)
    cnameTarget: str = ""
    contactEmail: str = ""
    force: bool = False


class DomainEventResult(BaseModel):
    domain: str
    status: CertStatusValue
    coveredBy: str = ""
    expiresAt: datetime | None = None
    messageCode: str = ""
    reasonCode: str = ""
    expected: str = ""
    observed: str = ""


class DomainTLSEventResponse(BaseModel):
    action: str
    code: str = ""
    domains: list[DomainEventResult] = Field(default_factory=list)


class DomainCertStatus(BaseModel):
    domain: str
    status: CertStatusValue
    coveredBy: str = ""
    issuer: str = ""
    expiresAt: datetime | None = None
    lastErrorCode: str = ""


class BatchStatusResponse(BaseModel):
    observedAt: datetime
    items: list[DomainCertStatus] = Field(default_factory=list)
