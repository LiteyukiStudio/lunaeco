from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

import dns.asyncresolver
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


def _normalize_ip(value: str) -> str:
    cleaned = value.strip()
    try:
        return ipaddress.ip_address(cleaned).compressed
    except ValueError:
        return cleaned


async def _query_records(
    resolver: dns.asyncresolver.Resolver,
    domain: str,
    rtype: str,
) -> tuple[list[str], bool]:
    """Return (records, had_transient_error)."""
    try:
        answers = await resolver.resolve(domain, rtype)
        if rtype == "CNAME":
            return [_normalize_host(str(rdata.target)) for rdata in answers], False
        return [_normalize_ip(str(rdata)) for rdata in answers], False
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], False
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException):
        return [], True


async def verify_domain_dns(
    domain: str,
    *,
    expected_cnames: list[str],
    expected_ips: set[str],
    timeout_seconds: float = 5.0,
) -> DNSCheckResult:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout_seconds
    resolver.timeout = timeout_seconds

    norm_domain = _normalize_host(domain)
    cleaned_cnames = [_normalize_host(c) for c in expected_cnames if c.strip()]
    normalized_expected_ips = {_normalize_ip(ip) for ip in expected_ips if ip.strip()}

    (observed_cnames, cname_err), (observed_a, a_err), (observed_aaaa, aaaa_err) = await asyncio.gather(
        _query_records(resolver, norm_domain, "CNAME"),
        _query_records(resolver, norm_domain, "A"),
        _query_records(resolver, norm_domain, "AAAA"),
    )
    observed_ips = observed_a + observed_aaaa

    if cleaned_cnames and observed_cnames:
        for obs in observed_cnames:
            for exp in cleaned_cnames:
                if obs == exp or obs.endswith("." + exp):
                    return DNSCheckResult(ok=True, expected=exp, observed=obs)

    if normalized_expected_ips and observed_ips:
        for ip in observed_ips:
            if ip in normalized_expected_ips:
                return DNSCheckResult(
                    ok=True,
                    expected=",".join(sorted(normalized_expected_ips)),
                    observed=ip,
                )

    # Support CNAME flattening / ALIAS records: resolve expected_cnames to IPs and compare.
    if cleaned_cnames and observed_ips and not observed_cnames:
        cname_ip_tasks = [
            _query_records(resolver, exp, rtype)
            for exp in cleaned_cnames
            for rtype in ("A", "AAAA")
        ]
        cname_ip_results = await asyncio.gather(*cname_ip_tasks)
        target_ips: set[str] = set()
        for recs, _ in cname_ip_results:
            target_ips.update(recs)
        for ip in observed_ips:
            if ip in target_ips:
                return DNSCheckResult(
                    ok=True,
                    expected=",".join(cleaned_cnames),
                    observed=ip,
                )

    # If no specific expected targets were configured, any valid A/AAAA/CNAME resolution passes.
    if not cleaned_cnames and not normalized_expected_ips:
        if observed_cnames or observed_ips:
            return DNSCheckResult(ok=True, observed=(observed_cnames or observed_ips)[0])
        if cname_err or a_err or aaaa_err:
            return DNSCheckResult(
                ok=False,
                reason_code="dns_lookup_timeout",
                expected="A/AAAA/CNAME",
                observed="",
            )
        return DNSCheckResult(ok=False, reason_code="dns_no_record", expected="A/AAAA/CNAME", observed="")

    expected_desc = ",".join(cleaned_cnames) if cleaned_cnames else ",".join(sorted(normalized_expected_ips))
    observed_desc = ",".join(observed_cnames or observed_ips)
    if not observed_desc:
        reason = "dns_lookup_timeout" if (cname_err or a_err or aaaa_err) else "dns_no_record"
    else:
        reason = "cname_mismatch" if cleaned_cnames else "ip_mismatch"
    return DNSCheckResult(
        ok=False,
        reason_code=reason,
        expected=expected_desc,
        observed=observed_desc,
    )
