from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime

from .cert_match import find_best_covering_cert, normalize_domain
from .config import Settings
from .dns_check import verify_domain_dns
from .models import (
    BatchStatusResponse,
    DomainCertStatus,
    DomainEventResult,
    DomainTLSEventPayload,
    DomainTLSEventResponse,
)
from .providers.base import CertProvider

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class DNSVerificationFailedError(Exception):
    def __init__(self, domains: list[DomainEventResult]) -> None:
        super().__init__("dns_verification_failed")
        self.domains = domains


class ExternalCertBridgeService:
    def __init__(self, settings: Settings, provider: CertProvider) -> None:
        self._settings = settings
        self._provider = provider
        self._domain_locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, key: str) -> asyncio.Lock:
        lock = self._domain_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._domain_locks[key] = lock
        return lock

    def _resolve_contact_email(self, requested_email: str) -> str:
        candidate = requested_email.strip().lower()
        if candidate and _EMAIL_RE.match(candidate) and not candidate.endswith((".local", ".invalid", ".test")):
            return candidate
        fallback = self._settings.default_acme_email.strip().lower()
        if fallback and _EMAIL_RE.match(fallback):
            return fallback
        raise ValueError("neither contactEmail nor DEFAULT_ACME_EMAIL is a valid email address")

    async def handle_event(self, payload: DomainTLSEventPayload) -> tuple[int, DomainTLSEventResponse]:
        if payload.eventType == "domain.tls.removed":
            removed = _unique_domains(payload.removedDomains or payload.domains)
            if removed:
                await self._provider.remove_domains_bound(payload.clusterId, removed)
            return 200, DomainTLSEventResponse(
                action="removed",
                domains=[DomainEventResult(domain=d, status="not-configured") for d in removed],
            )

        # domain.tls.requested
        domains = _unique_domains(payload.domains)
        removed = _unique_domains(payload.removedDomains)
        if removed:
            await self._provider.remove_domains_bound(payload.clusterId, removed)
        if not domains:
            return 200, DomainTLSEventResponse(action="noop", domains=[])

        # 1. Ensure custom domains are attached to the GoEdge website first.
        await self._provider.ensure_domains_bound(payload.clusterId, domains)

        # 2. Check existing active certificates in GoEdge (exact or single-level wildcard).
        certs = await self._provider.list_certificates()
        now = datetime.now(UTC)
        results: list[DomainEventResult] = []
        to_issue: list[str] = []
        covered_cert_ids: list[int] = []

        for domain in domains:
            if not payload.force:
                cert, matched_pattern, cert_status = find_best_covering_cert(
                    domain,
                    certs,
                    now=now,
                    warning_days=self._settings.cert_expiring_warning_days,
                )
                if cert is not None and cert_status == "ready":
                    covered_cert_ids.append(cert.cert_id)
                    results.append(
                        DomainEventResult(
                            domain=domain,
                            status="ready",
                            coveredBy=matched_pattern,
                            expiresAt=cert.not_after,
                            messageCode="covered_by_existing_cert",
                        )
                    )
                    continue
            to_issue.append(domain)

        if covered_cert_ids:
            await self._provider.ensure_certs_bound(payload.clusterId, covered_cert_ids)

        if not to_issue:
            return 200, DomainTLSEventResponse(action="skipped_covered", domains=results)

        # 3. Preflight DNS check before triggering ACME HTTP-01.
        if self._settings.dns_check_enabled:
            expected_cnames = list(self._settings.expected_cname_targets())
            expected_ips = self._settings.expected_node_ips()
            # Only fall back to Luna's cnameTarget when bridge has no explicit targets configured
            # and cnameTarget is a concrete hostname (not a wildcard like "*.apage.dev").
            candidate_cname = payload.cnameTarget.strip()
            if not expected_cnames and not expected_ips and candidate_cname and "*" not in candidate_cname:
                expected_cnames.append(candidate_cname)
            dns_failures: list[DomainEventResult] = []
            for domain in to_issue:
                check = await verify_domain_dns(
                    domain,
                    expected_cnames=expected_cnames,
                    expected_ips=expected_ips,
                    timeout_seconds=self._settings.dns_check_timeout_seconds,
                )
                if not check.ok:
                    dns_failures.append(
                        DomainEventResult(
                            domain=domain,
                            status="failed",
                            reasonCode=check.reason_code,
                            expected=check.expected,
                            observed=check.observed,
                        )
                    )
            if dns_failures:
                raise DNSVerificationFailedError(dns_failures)

        # 4. Trigger HTTP-01 issuance via GoEdge.
        contact_email = self._resolve_contact_email(payload.contactEmail)
        lock_key = ",".join(sorted(to_issue))
        async with self._lock_for(lock_key):
            await self._provider.trigger_http_issuance(payload.clusterId, to_issue, contact_email)

        for domain in to_issue:
            results.append(
                DomainEventResult(
                    domain=domain,
                    status="pending",
                    messageCode="acme_issuance_started",
                )
            )
        return 202, DomainTLSEventResponse(action="issuance_queued", domains=results)

    async def observe_statuses(self, domains: list[str]) -> BatchStatusResponse:
        now = datetime.now(UTC)
        unique = _unique_domains(domains)
        if not unique:
            await self._provider.ping()
            return BatchStatusResponse(observedAt=now, items=[])

        certs, tasks = await asyncio.gather(
            self._provider.list_certificates(),
            self._provider.list_acme_tasks(),
        )

        # Map domain -> latest ACME task state
        task_by_domain: dict[str, tuple[str, str]] = {}
        for task in tasks:
            for d in task.domains:
                if task.status == "failed":
                    task_by_domain[d] = ("failed", task.error_message or "acme_task_failed")
                elif task.status == "pending" and d not in task_by_domain:
                    task_by_domain[d] = ("pending", "")

        items: list[DomainCertStatus] = []
        for domain in unique:
            cert, matched_pattern, cert_status = find_best_covering_cert(
                domain,
                certs,
                now=now,
                warning_days=self._settings.cert_expiring_warning_days,
            )
            if cert is not None:
                items.append(
                    DomainCertStatus(
                        domain=domain,
                        status=cert_status,  # type: ignore[arg-type]
                        coveredBy=matched_pattern,
                        issuer=cert.issuer,
                        expiresAt=cert.not_after,
                    )
                )
                continue

            if domain in task_by_domain:
                t_status, t_err = task_by_domain[domain]
                items.append(
                    DomainCertStatus(
                        domain=domain,
                        status=t_status,  # type: ignore[arg-type]
                        lastErrorCode=t_err,
                    )
                )
                continue

            items.append(DomainCertStatus(domain=domain, status="not-configured"))

        return BatchStatusResponse(observedAt=now, items=items)


def _unique_domains(domains: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for d in domains:
        norm = normalize_domain(d)
        if not norm or norm in seen:
            continue
        seen.add(norm)
        out.append(norm)
    return out
