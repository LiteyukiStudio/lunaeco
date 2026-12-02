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
from cert_manager_goedge.providers.goedge_web import GoEdgeWebProvider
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


@pytest.mark.asyncio
async def test_goedge_web_provider_domain_and_cert_binding() -> None:
    from urllib.parse import parse_qs

    now_ts = int(time.time())
    server_names_state: list[dict] = [{"name": "existing.example.com", "type": "full", "subNames": []}]
    https_policy_state: dict = {
        "id": 77,
        "isOn": True,
        "certRefs": [{"isOn": True, "certId": 10}],
        "certs": [{"id": 10, "dnsNames": ["existing.example.com"]}],
        "clientCARefs": [],
        "clientCACerts": [],
        "minVersion": "TLS 1.2",
        "http2Enabled": True,
        "http3Enabled": False,
        "ocspIsOn": False,
        "clientAuthType": 0,
        "cipherSuitesIsOn": False,
        "cipherSuites": [],
        "hsts": None,
    }
    certs_state: list[dict] = [
        {"id": 10, "dnsNames": ["existing.example.com"], "timeEndAt": now_ts + 86400 * 60, "commonNames": ["LE"]},
    ]
    posted_paths: list[str] = []

    def tea_html(data: dict) -> str:
        return f'<html><script>window.TEA = {{"data":{json.dumps(data)},"module":"default"}};</script></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/":
            return httpx.Response(200, text='<html>"token":"login-tok-1"</html>')
        if request.method == "GET" and path == "/csrf/token":
            return httpx.Response(200, json={"code": 200, "data": {"token": "csrf-1"}})
        if request.method == "POST" and path == "/":
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.method == "GET" and path == "/servers/server/settings/serverNames":
            return httpx.Response(200, text=tea_html({"serverNames": server_names_state}))
        if request.method == "POST" and path == "/servers/server/settings/serverNames":
            posted_paths.append(path)
            form = parse_qs(request.content.decode())
            assert form["serverId"] == ["32"]
            server_names_state[:] = json.loads(form["serverNames"][0])
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.method == "GET" and path == "/servers/server/settings/https":
            return httpx.Response(
                200,
                text=tea_html(
                    {
                        "httpsConfig": {
                            "isOn": True,
                            "addresses": [{"protocol": "https", "portRange": "443"}],
                            "sslPolicy": https_policy_state,
                        }
                    }
                ),
            )
        if request.method == "POST" and path == "/servers/server/settings/https":
            posted_paths.append(path)
            form = parse_qs(request.content.decode())
            assert form["serverId"] == ["32"]
            assert form["isOn"] == ["1"]
            updated_policy = json.loads(form["sslPolicyJSON"][0])
            assert "certs" not in updated_policy
            assert "clientCACerts" not in updated_policy
            https_policy_state["certRefs"] = updated_policy["certRefs"]
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.method == "POST" and path == "/servers/certs/acme/userOptions":
            return httpx.Response(200, json={"code": 200, "data": {"users": [{"id": 5, "email": "ops@liteyuki.org"}]}})
        if request.method == "POST" and path == "/servers/certs/acme/create":
            posted_paths.append(path)
            form = parse_qs(request.content.decode())
            assert form["domains"] == ["sub.apage.dev"]
            assert form["authType"] == ["http"]
            return httpx.Response(200, json={"code": 200, "data": {"taskId": 41}})
        if request.method == "POST" and path == "/servers/certs/acme/run":
            posted_paths.append(path)
            certs_state.append(
                {"id": 99, "dnsNames": ["sub.apage.dev"], "timeEndAt": now_ts + 86400 * 90, "commonNames": ["LE"]}
            )
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.method == "GET" and path == "/servers/certs":
            return httpx.Response(200, text=tea_html({"certs": certs_state}))
        return httpx.Response(404)

    settings = Settings(
        cert_provider="goedge_web",
        goedge_web_base_url="http://goedge-web.local",
        goedge_web_username="admin",
        goedge_web_password="secret",
        goedge_default_server_id=32,
    )
    mock_client = httpx.AsyncClient(base_url="http://goedge-web.local", transport=httpx.MockTransport(handler))
    provider = GoEdgeWebProvider(settings, client=mock_client)

    # 1. Bind domain (first time posts; second time is idempotent no-op)
    await provider.ensure_domains_bound("clu_1", ["sub.apage.dev"])
    assert any(item["name"] == "sub.apage.dev" for item in server_names_state)
    await provider.ensure_domains_bound("clu_1", ["sub.apage.dev"])
    assert posted_paths.count("/servers/server/settings/serverNames") == 1

    # 2. Trigger ACME issuance -> background task runs and auto-binds new certId=99 to server 32
    await provider.trigger_http_issuance("clu_1", ["sub.apage.dev"], "ops@liteyuki.org")
    for task in list(provider._background_tasks):
        await task

    assert posted_paths.count("/servers/certs/acme/create") == 1
    assert posted_paths.count("/servers/certs/acme/run") == 1
    assert posted_paths.count("/servers/server/settings/https") == 1
    bound_cert_ids = {ref["certId"] for ref in https_policy_state["certRefs"]}
    assert bound_cert_ids == {10, 99}

    # 3. Binding already-attached certId=99 again is idempotent no-op
    await provider.ensure_certs_bound("clu_1", [99])
    assert posted_paths.count("/servers/server/settings/https") == 1

    await mock_client.aclose()
