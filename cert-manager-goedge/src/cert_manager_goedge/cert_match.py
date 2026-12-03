from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


@dataclass(frozen=True)
class CertRecord:
    cert_id: int
    dns_names: tuple[str, ...]
    not_after: datetime | None
    issuer: str = ""
    is_on: bool = True


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def cert_pattern_matches(pattern: str, domain: str) -> bool:
    """Standard RFC 6125 single-label wildcard TLS matching.

    `*.liteyuki.org` matches `app.liteyuki.org`, NOT `liteyuki.org` and NOT `a.b.liteyuki.org`.
    """
    pat = normalize_domain(pattern)
    dom = normalize_domain(domain)
    if not pat or not dom:
        return False
    if pat == dom:
        return True
    if pat.startswith("*."):
        suffix = pat[2:]
        if not suffix or "." not in suffix:
            return False
        if not dom.endswith("." + suffix):
            return False
        left = dom[: -(len(suffix) + 1)]
        return bool(left) and "." not in left
    return False


def find_best_covering_cert(
    domain: str,
    certs: list[CertRecord],
    *,
    now: datetime | None = None,
    warning_days: int = 7,
) -> tuple[CertRecord | None, str, str]:
    """Return (best_cert, matched_pattern, status) for a domain.

    status is one of: 'ready', 'degraded', 'expired', 'not-configured'.
    Prefers non-expired certs, exact matches over wildcard matches, and latest expiry.
    """
    current = now or datetime.now(UTC)
    warning_cutoff = current + timedelta(days=warning_days)

    best_active: tuple[int, int, datetime, CertRecord, str] | None = None
    best_expired: tuple[int, datetime, CertRecord, str] | None = None
    for cert in certs:
        if not cert.is_on:
            continue
        if cert.not_after is None:
            continue
        not_after = (
            cert.not_after
            if cert.not_after.tzinfo is not None
            else cert.not_after.replace(tzinfo=UTC)
        )

        for pat in cert.dns_names:
            if not cert_pattern_matches(pat, domain):
                continue
            is_exact = 1 if normalize_domain(pat) == normalize_domain(domain) else 0
            if not_after <= current:
                exp_candidate = (is_exact, not_after, cert, normalize_domain(pat))
                if best_expired is None or exp_candidate[:2] > best_expired[:2]:
                    best_expired = exp_candidate
                continue

            is_healthy = 1 if not_after > warning_cutoff else 0
            candidate = (is_healthy, is_exact, not_after, cert, normalize_domain(pat))
            if best_active is None or candidate[:3] > best_active[:3]:
                best_active = candidate

    if best_active is not None:
        is_healthy, _, _, cert, matched_pattern = best_active
        return cert, matched_pattern, ("ready" if is_healthy else "degraded")
    if best_expired is not None:
        _, _, cert, matched_pattern = best_expired
        return cert, matched_pattern, "expired"
    return None, "", "not-configured"
