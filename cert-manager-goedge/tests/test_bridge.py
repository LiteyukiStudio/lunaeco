from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest

from cert_manager_goedge.cert_match import CertRecord, cert_pattern_matches, find_best_covering_cert
from cert_manager_goedge.config import Settings
from cert_manager_goedge.main import create_app
from cert_manager_goedge.providers.base import ACMETaskState, ProviderError
from cert_manager_goedge.providers.goedge import GoEdgeProvider
from cert_manager_goedge.providers.goedge_web import GoEdgeWebProvider, _extract_tea_data
from cert_manager_goedge.security import HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_request


def test_single_level_wildcard_matching() -> None:
    assert cert_pattern_matches("*.liteyuki.org", "app.liteyuki.org")
    assert cert_pattern_matches("*.liteyuki.org", "APP.LITEYUKI.ORG")
    assert not cert_pattern_matches("*.liteyuki.org", "liteyuki.org")
    assert not cert_pattern_matches("*.liteyuki.org", "a.b.liteyuki.org")
    assert cert_pattern_matches("blog.example.com", "blog.example.com")


def test_find_best_covering_cert_prefers_exact_and_detects_expiring_and_expired() -> None:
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
    assert cert is not None and cert.cert_id == 3 and pat == "expired.example.com" and st == "expired"

    cert, pat, st = find_best_covering_cert("missing.example.com", certs, now=now, warning_days=7)
    assert cert is None and st == "not-configured"


def test_extract_tea_data_handles_embedded_module_and_fails_closed() -> None:
    html = '<html><script>window.TEA = {"data":{"note":"foo,\\"module\\":bar","serverNames":[{"name":"a.com"}]},"module":"default"};</script></html>'
    data = _extract_tea_data(html)
    assert data["serverNames"] == [{"name": "a.com"}]

    with pytest.raises(ProviderError):
        _extract_tea_data("<html><body>502 Bad Gateway</body></html>")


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
async def test_api_fail_closed_without_secret_and_enforces_hmac_and_idempotency() -> None:
    provider = _FakeProvider()
    app_no_secret = create_app(
        settings=Settings(luna_signing_secret="", default_acme_email="ops@liteyuki.org", dns_check_enabled=False),
        provider=provider,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_no_secret), base_url="http://test") as client:
        r = await client.get("/v1/certificates/status?domains=app.liteyuki.org")
        assert r.status_code == 500
        assert r.json()["code"] == "bridge_signing_secret_missing"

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
        force_default_acme_email=True,
        dns_check_enabled=False,
    )
    app = create_app(settings=settings, provider=provider)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Missing signature -> 401 with structured error code
        r = await client.get("/v1/certificates/status?domains=app.liteyuki.org")
        assert r.status_code == 401
        assert r.json()["code"] == "missing_signature_headers"

        # Signed status check -> 200 ready
        uri = "/v1/certificates/status?domains=app.liteyuki.org"
        r = await client.get(uri, headers=_signed_headers(secret, "GET", uri))
        assert r.status_code == 200
        assert r.headers.get("cache-control") == "no-store"
        body = r.json()
        assert body["items"][0]["status"] == "ready"
        assert body["items"][0]["coveredBy"] == "*.liteyuki.org"

        # Covered domain -> 200 skipped_covered + binds existing cert
        payload = {
            "eventId": "evt_1",
            "eventType": "domain.tls.requested",
            "idempotencyKey": "idem_covered_1",
            "clusterId": "clu_1",
            "domains": ["app.liteyuki.org"],
            "contactEmail": "user@example.com",
            "force": False,
        }
        raw = json.dumps(payload).encode()
        r = await client.post(
            "/v1/events/domain-tls",
            content=raw,
            headers={**_signed_headers(secret, "POST", "/v1/events/domain-tls", raw), "Content-Type": "application/json"},
        )
        assert r.status_code == 200
        assert r.json()["action"] == "skipped_covered"
        assert provider.bound == [("clu_1", ["app.liteyuki.org"])]
        assert provider.bound_certs == [("clu_1", [10])]
        assert provider.issued == []

        # Force=True -> 202 issuance_queued, uses DEFAULT_ACME_EMAIL when force_default_acme_email=True
        payload["force"] = True
        payload["idempotencyKey"] = "idem_force_1"
        raw = json.dumps(payload).encode()
        headers = {**_signed_headers(secret, "POST", "/v1/events/domain-tls", raw), "Content-Type": "application/json"}
        r = await client.post("/v1/events/domain-tls", content=raw, headers=headers)
        assert r.status_code == 202
        assert r.json()["action"] == "issuance_queued"
        assert provider.issued == [("clu_1", ["app.liteyuki.org"], "ops@liteyuki.org")]

        # Replay with identical idempotencyKey -> returns cached 202 without calling provider again
        r2 = await client.post("/v1/events/domain-tls", content=raw, headers=headers)
        assert r2.status_code == 202
        assert len(provider.issued) == 1


@pytest.mark.asyncio
async def test_observe_statuses_latest_task_wins_and_surfaces_degraded_and_expired() -> None:
    secret = "test-hmac-secret"
    now = datetime.now(UTC)
    provider = _FakeProvider(
        certs=[
            CertRecord(cert_id=2, dns_names=("expiring.example.com",), not_after=now + timedelta(days=2), issuer="LE"),
            CertRecord(cert_id=3, dns_names=("expired.example.com",), not_after=now - timedelta(days=1), issuer="LE"),
        ],
        tasks=[
            # Newer pending task must beat older failed task regardless of ordering
            ACMETaskState(task_id=20, domains=("retry.example.com",), status="pending"),
            ACMETaskState(task_id=10, domains=("retry.example.com",), status="failed", error_message="HTTP-01 404"),
            ACMETaskState(task_id=30, domains=("expiring.example.com",), status="failed", error_message="rate limit exceeded"),
        ],
    )
    app = create_app(
        settings=Settings(luna_signing_secret=secret, default_acme_email="ops@liteyuki.org", dns_check_enabled=False),
        provider=provider,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        uri = "/v1/certificates/status?domains=retry.example.com,expiring.example.com,expired.example.com"
        r = await client.get(uri, headers=_signed_headers(secret, "GET", uri))
        assert r.status_code == 200
        by_domain = {item["domain"]: item for item in r.json()["items"]}
        assert by_domain["retry.example.com"]["status"] == "pending"
        assert by_domain["expiring.example.com"]["status"] == "degraded"
        assert by_domain["expiring.example.com"]["lastErrorCode"] == "acme_rate_limited"
        assert by_domain["expired.example.com"]["status"] == "expired"


@pytest.mark.asyncio
async def test_goedge_provider_token_domain_and_async_cert_binding() -> None:
    now_ts = int(time.time())
    calls: list[tuple[str, dict]] = []
    server_names = [{"name": "*.liteyuki.org", "type": "full", "subNames": []}]
    ssl_policy = {
        "id": 55,
        "http2Enabled": True,
        "http3Enabled": False,
        "minVersion": "TLS 1.2",
        "certRefs": [{"isOn": True, "certId": 1}],
        "hsts": None,
        "ocspIsOn": False,
        "clientAuthType": 0,
        "clientCARefs": [],
        "cipherSuitesIsOn": False,
        "cipherSuites": [],
    }
    certs_list: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode() or "{}")
        calls.append((request.url.path, payload))
        if request.url.path == "/APIAccessTokenService/getAPIAccessToken":
            return httpx.Response(200, json={"code": 200, "data": {"token": "tok-123", "expiresAt": now_ts + 3600}})
        if request.url.path == "/ServerService/findEnabledServer":
            return httpx.Response(
                200,
                json={
                    "code": 200,
                    "data": {
                        "server": {
                            "serverNamesJSON": json.dumps(server_names),
                            "httpsJSON": json.dumps({"sslPolicyRef": {"isOn": True, "sslPolicyId": 55}}),
                        }
                    },
                },
            )
        if request.url.path == "/ServerService/updateServerNames":
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.url.path == "/ACMETaskService/listEnabledACMETasks":
            return httpx.Response(200, json={"code": 200, "data": {"acmeTasks": []}})
        if request.url.path == "/ACMEUserService/listACMEUsers":
            return httpx.Response(200, json={"code": 200, "data": {"acmeUsers": [{"id": 7, "email": "alice@example.com"}]}})
        if request.url.path == "/ACMETaskService/createACMETask":
            return httpx.Response(200, json={"code": 200, "data": {"acmeTaskId": 99}})
        if request.url.path == "/ACMETaskService/runACMETask":
            certs_list.append(
                {"id": 88, "dnsNames": ["blog.alice.com"], "timeEndAt": now_ts + 86400 * 90, "commonNames": ["LE"]}
            )
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.url.path == "/SSLCertService/listSSLCerts":
            return httpx.Response(200, json={"code": 200, "data": {"sslCertsJSON": json.dumps(certs_list)}})
        if request.url.path == "/SSLPolicyService/findEnabledSSLPolicyConfig":
            return httpx.Response(200, json={"code": 200, "data": {"sslPolicyJSON": json.dumps(ssl_policy)}})
        if request.url.path == "/SSLPolicyService/updateSSLPolicy":
            ssl_policy["certRefs"] = json.loads(payload["sslCertsJSON"])
            assert payload["hstsJSON"] == ""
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
    await provider.close()
    await mock_client.aclose()

    assert {ref["certId"] for ref in ssl_policy["certRefs"]} == {1, 88}


@pytest.mark.asyncio
async def test_goedge_web_provider_domain_cert_binding_and_safe_removal() -> None:
    now_ts = int(time.time())
    server_names_state: list[dict] = [
        {"name": "existing.example.com", "type": "full", "subNames": ["keep-sub.example.com"]},
    ]
    https_policy_state: dict = {
        "id": 77,
        "isOn": True,
        "certRefs": [{"isOn": True, "certId": 10}],
        "certs": [{"id": 10, "dnsNames": ["*.example.com"]}],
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
        {"id": 10, "dnsNames": ["*.example.com"], "timeEndAt": now_ts + 86400 * 60, "commonNames": ["LE"]},
    ]
    tasks_state: list[dict] = []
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
        if request.method == "GET" and path == "/servers/certs/acme":
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, text=tea_html({"tasks": tasks_state if page == 1 else []}))
        if request.method == "POST" and path == "/servers/certs/acme/userOptions":
            return httpx.Response(200, json={"code": 200, "data": {"users": [{"id": 5, "email": "ops@liteyuki.org"}]}})
        if request.method == "POST" and path == "/servers/certs/acme/create":
            posted_paths.append(path)
            form = parse_qs(request.content.decode())
            assert form["domains"] == ["sub.apage.dev"]
            assert form["authType"] == ["http"]
            tasks_state.append({"id": 41, "domains": ["sub.apage.dev"], "log": {}})
            return httpx.Response(200, json={"code": 200, "data": {"taskId": 41}})
        if request.method == "POST" and path == "/servers/certs/acme/run":
            posted_paths.append(path)
            certs_state.append(
                {"id": 99, "dnsNames": ["sub.apage.dev"], "timeEndAt": now_ts + 86400 * 90, "commonNames": ["LE"]}
            )
            tasks_state[-1]["log"] = {"isOk": True}
            return httpx.Response(200, json={"code": 200, "data": {}})
        if request.method == "GET" and path == "/servers/certs":
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, text=tea_html({"certs": certs_state if page == 1 else []}))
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
    assert {ref["certId"] for ref in https_policy_state["certRefs"]} == {10, 99}

    # 3. Removing primary name 'existing.example.com' preserves 'keep-sub.example.com' AND keeps wildcard cert 10!
    await provider.remove_domains_bound("clu_1", ["existing.example.com"])
    remaining_names = {entry["name"] for entry in server_names_state}
    assert "keep-sub.example.com" in remaining_names
    assert "existing.example.com" not in remaining_names
    assert {ref["certId"] for ref in https_policy_state["certRefs"]} == {10, 99}

    # 4. Removing 'sub.apage.dev' removes domain AND safely unbinds orphaned cert 99 while keeping wildcard cert 10!
    await provider.remove_domains_bound("clu_1", ["sub.apage.dev"])
    assert "sub.apage.dev" not in {entry["name"] for entry in server_names_state}
    assert {ref["certId"] for ref in https_policy_state["certRefs"]} == {10}

    await provider.close()
    await mock_client.aclose()
