from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from cert_manager_goedge.cert_match import CertRecord, cert_pattern_matches, find_best_covering_cert
from cert_manager_goedge.config import Settings
from cert_manager_goedge.main import create_app
from cert_manager_goedge.providers.base import ACMETaskState
from cert_manager_goedge.providers.goedge import GoEdgeProvider
from cert_manager_goedge.security import HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request


def test_single_level_wildcard_matching() -> None:
    assert cert_pattern_matches("*.liteyuki.org", "app.liteyuki.org")
    assert cert_pattern_matches("*.liteyuki.org", "APP.LITEYUKI.ORG")
    assert not cert_pattern_matches("*.liteyuki.org", "liteyuki.org")
    assert not cert_pattern_matches("*.liteyuki.org", "a.b.liteyuki.org")
    assert cert_pattern_matches("blog.example.com", "blog.example.com")


def test_find_best_covering_cert_prefers_exact_and_detects_expiring() -> None:
    now = datetime(2026, 12, 3, 0, 0, tzinfo=UTC)
    certs = [
        CertRecord(cert_id=1, dns_names=("*.liteyuki.org",), not_after=now + timedelta(days=60), issuer="LE"),
        CertRecord(cert_id=2, dns_names=("expiring.example.com",), not_after=now + timedelta(days=3), issuer="LE"),
        CertRecord(cert_id=3, dns_names=("expired.example.com",), not_after=now - timedelta(days=1), issuer="LE"),
    ]
    cert, pat, st = find_best_covering_cert("blog.liteyuki.org", certs, now=now, warning_days=7)
    assert cert is not None and pat == "*.liteyuki.org" and st == "ready"

    cert, pat, st = find_best_covering_cert("expiring.example.com", certs, now=now, warning_days=7)
    assert cert is not None and pat == "expiring.example.com" and st == "degraded"

    cert, pat, st = find_best_covering_cert("expired.example.com", certs, now=now, warning_days=7)
    assert cert is None and st == "not-configured"


class _FakeProvider:
    def __init__(self, certs: list[CertRecord] | None = None, tasks: list[ACMETaskState] | None = None) -> None:
        self.certs = certs or []
        self.tasks = tasks or []
        self.bound: list[tuple[str, list[str]]] = []
        self.bound_certs: list[tuple[str, list[int]]] = []
        self.removed: list[tuple[str, list[str]]] = []
        self.issued: list[tuple[str, list[str], str]] = []

    async def close(self) -> None:
        return None

    async def ping(self) -> None:
        return None

    async def list_certificates(self) -> list[CertRecord]:
        return self.certs

    async def list_acme_tasks(self) -> list[ACMETaskState]:
        return self.tasks

    async def ensure_domains_bound(self, cluster_id: str, domains: list[str]) -> None:
        self.bound.append((cluster_id, domains))

    async def ensure_certs_bound(self, cluster_id: str, cert_ids: list[int]) -> None:
        self.bound_certs.append((cluster_id, cert_ids))

    async def remove_domains_bound(self, cluster_id: str, domains: list[str]) -> None:
        self.removed.append((cluster_id, domains))

    async def trigger_http_issuance(self, cluster_id: str, domains: list[str], contact_email: str) -> None:
        self.issued.append((cluster_id, domains, contact_email))


def _signed_headers(secret: str, method: str, request_uri: str, body: bytes = b"") -> dict[str, str]:
    ts = int(time.time())
    return {
        HEADER_TIMESTAMP: str(ts),
        HEADER_SIGNATURE: sign_request(secret, ts, method, request_uri, body),
    }


@pytest.mark.asyncio
async def test_api_skips_covered_domain_and_enforces_hmac() -> None:
    secret = "test-hmac-secret"
    now = datetime.now(UTC)
    provider = _FakeProvider(
        certs=[
            CertRecord(
                cert_id=10,
                dns_names=("*.liteyuki.org",),
                not_after=now + timedelta(days=45),
                issuer="Let's Encrypt",
            )
        ]
    )
    settings = Settings(
        luna_signing_secret=secret,
        default_acme_email="ops@liteyuki.org",
        dns_check_enabled=False,
    )
    app = create_app(settings=settings, provider=provider)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Missing signature rejected
        r = await client.get("/v1/certificates/status?domains=app.liteyuki.org")
        assert r.status_code == 401

        # Signed status query succeeds
        uri = "/v1/certificates/status?domains=app.liteyuki.org,missing.example.com"
        r = await client.get(uri, headers=_signed_headers(secret, "GET", uri))
        assert r.status_code == 200
        assert r.headers.get("cache-control") == "no-store"
        items = {item["domain"]: item for item in r.json()["items"]}
        assert items["app.liteyuki.org"]["status"] == "ready"
        assert items["app.liteyuki.org"]["coveredBy"] == "*.liteyuki.org"
        assert items["missing.example.com"]["status"] == "not-configured"

        # Covered domain skips ACME issuance when force=False
        body = json.dumps(
            {
                "eventType": "domain.tls.requested",
                "clusterId": "clu_1",
                "domains": ["app.liteyuki.org"],
                "contactEmail": "user@example.com",
                "force": False,
            }
        ).encode()
        r = await client.post(
            "/v1/events/domain-tls",
            content=body,
            headers={**_signed_headers(secret, "POST", "/v1/events/domain-tls", body), "Content-Type": "application/json"},
        )
        assert r.status_code == 200
        assert r.json()["action"] == "skipped_covered"
        assert provider.issued == []

        # Force=True triggers HTTP-01 issuance with user email
        body_force = json.dumps(
            {
                "eventType": "domain.tls.requested",
                "clusterId": "clu_1",
                "domains": ["app.liteyuki.org"],
                "contactEmail": "user@example.com",
                "force": True,
            }
        ).encode()
        r = await client.post(
            "/v1/events/domain-tls",
            content=body_force,
            headers={**_signed_headers(secret, "POST", "/v1/events/domain-tls", body_force), "Content-Type": "application/json"},
        )
        assert r.status_code == 202
        assert r.json()["action"] == "issuance_queued"
        assert provider.issued == [("clu_1", ["app.liteyuki.org"], "user@example.com")]


@pytest.mark.asyncio
async def test_goedge_provider_token_and_domain_binding() -> None:
    calls: list[tuple[str, dict]] = []
    server_names = [{"name": "*.liteyuki.org", "type": "full", "subNames": []}]

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode() or "{}")
        calls.append((request.url.path, payload))
        if request.url.path == "/APIAccessTokenService/getAPIAccessToken":
            return httpx.Response(200, json={"code": 200, "data": {"token": "tok-123", "expiresAt": int(time.time()) + 3600}})
        if request.url.path == "/ServerService/findEnabledServer":
            return httpx.Response(200, json={"code": 200, "data": {"server": {"serverNamesJSON": json.dumps(server_names)}}})
        if request.url.path == "/ServerService/updateServerNames":
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.url.path == "/ACMEUserService/listACMEUsers":
            return httpx.Response(200, json={"code": 200, "data": {"acmeUsers": [{"id": 7, "email": "alice@example.com"}]}})
        if request.url.path == "/ACMETaskService/createACMETask":
            return httpx.Response(200, json={"code": 200, "data": {"acmeTaskId": 99}})
        if request.url.path == "/ACMETaskService/runACMETask":
            return httpx.Response(200, json={"code": 200, "data": {}})
        return httpx.Response(404)

    settings = Settings(
        goedge_api_base_url="http://goedge.local",
        goedge_access_key_id="ak_1",
        goedge_access_key_secret="sk_1",
        goedge_default_server_id=5,
    )
    mock_client = httpx.AsyncClient(base_url="http://goedge.local", transport=httpx.MockTransport(handler))
    provider = GoEdgeProvider(settings, client=mock_client)

    await provider.ensure_domains_bound("clu_1", ["blog.alice.com"])
    await provider.trigger_http_issuance("clu_1", ["blog.alice.com"], "alice@example.com")
    await mock_client.aclose()

    paths = [p for p, _ in calls]
    assert paths == [
        "/APIAccessTokenService/getAPIAccessToken",
        "/ServerService/findEnabledServer",
        "/ServerService/updateServerNames",
        "/ACMEUserService/listACMEUsers",
        "/ACMETaskService/createACMETask",
        "/ACMETaskService/runACMETask",
    ]
    update_payload = calls[2][1]
    updated_names = json.loads(update_payload["serverNamesJSON"])
    assert any(item["name"] == "blog.alice.com" for item in updated_names)
    assert any(item["name"] == "*.liteyuki.org" for item in updated_names)
