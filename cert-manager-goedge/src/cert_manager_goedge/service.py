from __future__ import annotations

import asyncio
import logging
import re
import time
import weakref
from contextlib import AsyncExitStack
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
from .providers.base import ACMETaskState, CertProvider

logger = logging.getLogger(__name__)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_IDEMPOTENCY_MAX_ENTRIES = 2048


class DNSVerificationFailedError(Exception):
    def __init__(self, domains: list[DomainEventResult]) -> None:
        super().__init__("domain DNS verification failed")
        self.domains = domains


def _normalize_acme_error_code(raw_error: str) -> str:
    msg = (raw_error or "").strip().lower()
    if not msg:
        return "acme_task_failed"
    if "rate" in msg and "limit" in msg:
        return "acme_rate_limited"
    if "dns" in msg or "nxdomain" in msg or "servfail" in msg:
        return "acme_dns_error"
    if "403" in msg or "404" in msg or "http-01" in msg or "unauthorized" in msg or "invalid response" in msg:
        return "acme_http_challenge_failed"
    if "timeout" in msg or "timed out" in msg:
        return "acme_timeout"
    return "acme_task_failed"


class ExternalCertBridgeService:
    def __init__(self, settings: Settings, provider: CertProvider) -> None:
        self._settings = settings
        self._provider = provider
        self._domain_locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()
        self._idempotency_cache: dict[str, tuple[float, int, DomainTLSEventResponse]] = {}

    def _lock_for_domain(self, domain: str) -> asyncio.Lock:
        lock = self._domain_locks.get(domain)
        if lock is None:
            lock = asyncio.Lock()
            self._domain_locks[domain] = lock
        return lock

    def _idempotency_ttl(self) -> float:
        return float(max(self._settings.luna_timestamp_skew_seconds * 2, 600))

    def _get_cached_idempotency(self, key: str) -> tuple[int, DomainTLSEventResponse] | None:
        if not key:
            return None
        now_mono = time.monotonic()
        entry = self._idempotency_cache.get(key)
        if entry is None:
            return None
        expires_at, status_code, resp = entry
        if expires_at <= now_mono:
            self._idempotency_cache.pop(key, None)
            return None
        return status_code, resp

    def _set_cached_idempotency(self, key: str, status_code: int, resp: DomainTLSEventResponse) -> None:
        if not key:
            return
        now_mono = time.monotonic()
        if len(self._idempotency_cache) >= _IDEMPOTENCY_MAX_ENTRIES:
            expired_keys = [k for k, (exp, _, _) in self._idempotency_cache.items() if exp <= now_mono]
            for k in expired_keys:
                self._idempotency_cache.pop(k, None)
            if len(self._idempotency_cache) >= _IDEMPOTENCY_MAX_ENTRIES:
                oldest_key = next(iter(self._idempotency_cache))
                self._idempotency_cache.pop(oldest_key, None)
        self._idempotency_cache[key] = (now_mono + self._idempotency_ttl(), status_code, resp)

    def _resolve_contact_email(self, requested_email: str) -> str:
        fallback = self._settings.default_acme_email.strip().lower()
        candidate = requested_email.strip().lower()
        candidate_valid = bool(
            candidate
            and _EMAIL_RE.match(candidate)
            and not candidate.endswith((".local", ".invalid", ".test"))
        )
        fallback_valid = bool(fallback and _EMAIL_RE.match(fallback))

        if self._settings.force_default_acme_email:
            if fallback_valid:
                return fallback
            if candidate_valid:
                return candidate
        else:
            if candidate_valid:
                return candidate
            if fallback_valid:
                return fallback

        raise ValueError("neither contactEmail nor DEFAULT_ACME_EMAIL is a valid email address")

    async def handle_event(self, payload: DomainTLSEventPayload) -> tuple[int, DomainTLSEventResponse]:
        idem_key = payload.idempotencyKey.strip()
        cached = self._get_cached_idempotency(idem_key)
        if cached is not None:
            return cached

        if payload.eventType == "domain.tls.removed":
            removed = _unique_domains(payload.removedDomains or payload.domains)
            if removed:
                await self._provider.remove_domains_bound(payload.clusterId, removed)
            resp = DomainTLSEventResponse(
                action="removed",
                domains=[DomainEventResult(domain=d, status="not-configured") for d in removed],
            )
            self._set_cached_idempotency(idem_key, 200, resp)
            return 200, resp

        # domain.tls.requested
        domains = _unique_domains(payload.domains)
        removed = _unique_domains(payload.removedDomains)
        if removed:
            await self._provider.remove_domains_bound(payload.clusterId, removed)
        if not domains:
            resp = DomainTLSEventResponse(action="noop", domains=[])
            self._set_cached_idempotency(idem_key, 200, resp)
            return 200, resp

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
            resp = DomainTLSEventResponse(action="skipped_covered", domains=results)
            self._set_cached_idempotency(idem_key, 200, resp)
            return 200, resp

        # 3. Preflight DNS check before triggering ACME HTTP-01 (run concurrently across domains).
        if self._settings.dns_check_enabled:
            expected_cnames = list(self._settings.expected_cname_targets())
            expected_ips = self._settings.expected_node_ips()
            # Only fall back to Luna's cnameTarget when bridge has no explicit targets configured
            # and cnameTarget is a concrete hostname (not a wildcard like "*.apage.dev").
            candidate_cname = payload.cnameTarget.strip()
            if not expected_cnames and not expected_ips and candidate_cname and "*" not in candidate_cname:
                expected_cnames.append(candidate_cname)
            checks = await asyncio.gather(
                *(
                    verify_domain_dns(
                        domain,
                        expected_cnames=expected_cnames,
                        expected_ips=expected_ips,
                        timeout_seconds=self._settings.dns_check_timeout_seconds,
                    )
                    for domain in to_issue
                )
            )
            dns_failures: list[DomainEventResult] = []
            for domain, check in zip(to_issue, checks, strict=True):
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

        # 4. Trigger HTTP-01 issuance via GoEdge, acquiring per-domain locks in sorted order.
        contact_email = self._resolve_contact_email(payload.contactEmail)
        async with AsyncExitStack() as stack:
            for dom in sorted(to_issue):
                await stack.enter_async_context(self._lock_for_domain(dom))
            await self._provider.trigger_http_issuance(payload.clusterId, to_issue, contact_email)

        for domain in to_issue:
            results.append(
                DomainEventResult(
                    domain=domain,
                    status="pending",
                    messageCode="acme_issuance_started",
                )
            )
        resp = DomainTLSEventResponse(action="issuance_queued", domains=results)
        self._set_cached_idempotency(idem_key, 202, resp)
        return 202, resp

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

        # Pick the LATEST ACME task (highest task_id) per domain so newer pending/succeeded tasks
        # are never overwritten by historical failed tasks.
        latest_task_by_domain: dict[str, ACMETaskState] = {}
        for task in tasks:
            for d in task.domains:
                prev = latest_task_by_domain.get(d)
                if prev is None or task.task_id >= prev.task_id:
                    latest_task_by_domain[d] = task

        items: list[DomainCertStatus] = []
        for domain in unique:
            cert, matched_pattern, cert_status = find_best_covering_cert(
                domain,
                certs,
                now=now,
                warning_days=self._settings.cert_expiring_warning_days,
            )
            latest_task = latest_task_by_domain.get(domain)

            if cert is not None and cert_status == "ready":
                items.append(
                    DomainCertStatus(
                        domain=domain,
                        status="ready",
                        coveredBy=matched_pattern,
                        issuer=cert.issuer,
                        expiresAt=cert.not_after,
                    )
                )
                continue

            if cert is not None and cert_status == "degraded":
                renewal_err = ""
                if latest_task is not None and latest_task.status == "failed":
                    renewal_err = _normalize_acme_error_code(latest_task.error_message)
                items.append(
                    DomainCertStatus(
                        domain=domain,
                        status="degraded",
                        coveredBy=matched_pattern,
                        issuer=cert.issuer,
                        expiresAt=cert.not_after,
                        lastErrorCode=renewal_err,
                    )
                )
                continue

            if latest_task is not None and latest_task.status == "pending":
                items.append(DomainCertStatus(domain=domain, status="pending"))
                continue

            if latest_task is not None and latest_task.status == "failed":
                items.append(
                    DomainCertStatus(
                        domain=domain,
                        status="failed",
                        lastErrorCode=_normalize_acme_error_code(latest_task.error_message),
                    )
                )
                continue

            if cert is not None and cert_status == "expired":
                items.append(
                    DomainCertStatus(
                        domain=domain,
                        status="expired",
                        coveredBy=matched_pattern,
                        issuer=cert.issuer,
                        expiresAt=cert.not_after,
                    )
                )
                continue

            items.append(DomainCertStatus(domain=domain, status="not-configured"))

        return BatchStatusResponse(observedAt=now, items=items)


def _unique_domains(domains: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in domains:
        norm = normalize_domain(raw)
        if not norm or norm in seen:
            continue
        seen.add(norm)
        result.append(norm)
    return result
