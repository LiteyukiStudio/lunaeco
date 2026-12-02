from __future__ import annotations

import asyncio
from dataclasses import dataclass

import dns.exception
import dns.resolver


@dataclass(frozen=True)
class DNSCheckResult:
    ok: bool
    reason_code: str = ""
    expected: str = ""
    observed: str = ""


def _normalize_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _resolve_sync(
    domain: str,
    expected_cnames: list[str],
    expected_ips: set[str],
    timeout_seconds: float,
) -> DNSCheckResult:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout_seconds
    resolver.timeout = timeout_seconds

    observed_cnames: list[str] = []
    try:
        answers = resolver.resolve(domain, "CNAME")
        observed_cnames = [_normalize_host(str(rdata.target)) for rdata in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
        observed_cnames = []

    if expected_cnames and observed_cnames:
        for obs in observed_cnames:
            for exp in expected_cnames:
                if obs == exp or obs.endswith("." + exp):
                    return DNSCheckResult(ok=True, expected=exp, observed=obs)

    observed_ips: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(domain, rtype)
            observed_ips.extend(str(rdata) for rdata in answers)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            continue

    if expected_ips and observed_ips:
        for ip in observed_ips:
            if ip in expected_ips:
                return DNSCheckResult(ok=True, expected=",".join(sorted(expected_ips)), observed=ip)

    # If no specific expected targets were configured, any valid A/AAAA/CNAME resolution passes.
    if not expected_cnames and not expected_ips:
        if observed_cnames or observed_ips:
            return DNSCheckResult(ok=True, observed=(observed_cnames or observed_ips)[0])
        return DNSCheckResult(ok=False, reason_code="dns_no_record", expected="A/AAAA/CNAME", observed="")

    expected_desc = ",".join(expected_cnames) if expected_cnames else ",".join(sorted(expected_ips))
    observed_desc = ",".join(observed_cnames or observed_ips)
    reason = "cname_mismatch" if expected_cnames else "ip_mismatch"
    if not observed_desc:
        reason = "dns_no_record"
    return DNSCheckResult(
        ok=False,
        reason_code=reason,
        expected=expected_desc,
        observed=observed_desc,
    )


async def verify_domain_dns(
    domain: str,
    *,
    expected_cnames: list[str],
    expected_ips: set[str],
    timeout_seconds: float = 5.0,
) -> DNSCheckResult:
    cleaned_cnames = [_normalize_host(c) for c in expected_cnames if c.strip()]
    return await asyncio.to_thread(
        _resolve_sync,
        _normalize_host(domain),
        cleaned_cnames,
        expected_ips,
        timeout_seconds,
    )
