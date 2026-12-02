from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from ..cert_match import CertRecord, normalize_domain
from ..config import Settings
from .base import ACMETaskState, ProviderError

logger = logging.getLogger(__name__)


class GoEdgeProvider:
    """Stateless GoEdge HTTP API adapter with automatic AccessToken caching & renewal."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=settings.goedge_api_base_url,
            timeout=settings.goedge_api_timeout_seconds,
            follow_redirects=False,
            verify=settings.goedge_verify_tls,
        )
        self._token_lock = asyncio.Lock()
        self._server_lock = asyncio.Lock()
        self._access_token: str = ""
        self._token_expires_at: float = 0.0

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _get_token(self, force_refresh: bool = False) -> str:
        now = time.time()
        if not force_refresh and self._access_token and now < self._token_expires_at - 60:
            return self._access_token

        async with self._token_lock:
            now = time.time()
            if not force_refresh and self._access_token and now < self._token_expires_at - 60:
                return self._access_token

            if not self._settings.goedge_access_key_id or not self._settings.goedge_access_key_secret:
                raise ProviderError("GoEdge AccessKey credentials are not configured")

            try:
                resp = await self._client.post(
                    "/APIAccessTokenService/getAPIAccessToken",
                    json={
                        "type": self._settings.goedge_access_key_type,
                        "accessKeyId": self._settings.goedge_access_key_id,
                        "accessKey": self._settings.goedge_access_key_secret,
                    },
                )
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge token request failed: {exc}") from exc

            if resp.status_code != 200:
                raise ProviderError(f"GoEdge token endpoint returned HTTP {resp.status_code}")

            body = resp.json()
            if body.get("code") != 200:
                raise ProviderError(f"GoEdge token error: {body.get('message', 'unknown error')}")
            data = body.get("data") or {}
            token = str(data.get("token") or "").strip()
            if not token:
                raise ProviderError("GoEdge returned empty access token")
            expires_at = float(data.get("expiresAt") or (now + 3600))
            self._access_token = token
            self._token_expires_at = expires_at
            return token

    async def _call(self, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        for attempt in range(2):
            token = await self._get_token(force_refresh=(attempt == 1))
            try:
                resp = await self._client.post(
                    path,
                    headers={"X-Edge-Access-Token": token},
                    json=payload or {},
                )
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge API {path} transport error: {exc}") from exc

            if resp.status_code == 401 and attempt == 0:
                continue
            if resp.status_code != 200:
                raise ProviderError(f"GoEdge API {path} returned HTTP {resp.status_code}")

            body = resp.json()
            code = body.get("code")
            if code in (401, 403) and attempt == 0:
                continue
            if code != 200:
                raise ProviderError(f"GoEdge API {path} error ({code}): {body.get('message', '')}")
            return body.get("data") or {}

        raise ProviderError(f"GoEdge API {path} authentication failed after retry")

    async def ping(self) -> None:
        await self._get_token()

    async def list_certificates(self) -> list[CertRecord]:
        certs: list[CertRecord] = []
        offset = 0
        page_size = 200
        while True:
            data = await self._call(
                "/SSLCertService/listSSLCerts",
                {"offset": offset, "size": page_size, "isAvailable": True},
            )
            raw_list = data.get("sslCerts") or []
            if not raw_list:
                break
            for item in raw_list:
                dns_names = tuple(
                    normalize_domain(name)
                    for name in (item.get("dnsNames") or [])
                    if isinstance(name, str) and name.strip()
                )
                end_ts = item.get("timeEndAt")
                not_after = (
                    datetime.fromtimestamp(int(end_ts), tz=UTC)
                    if end_ts and int(end_ts) > 0
                    else None
                )
                common_names = item.get("commonNames") or []
                issuer = str(common_names[0]) if common_names else str(item.get("name") or "")
                certs.append(
                    CertRecord(
                        cert_id=int(item.get("id") or 0),
                        dns_names=dns_names,
                        not_after=not_after,
                        issuer=issuer,
                        is_on=bool(item.get("isOn", True)),
                    )
                )
            if len(raw_list) < page_size:
                break
            offset += page_size
        return certs

    async def list_acme_tasks(self) -> list[ACMETaskState]:
        data = await self._call(
            "/ACMETaskService/listEnabledACMETasks",
            {"offset": 0, "size": 200},
        )
        raw_tasks = data.get("acmeTasks") or []
        tasks: list[ACMETaskState] = []
        for item in raw_tasks:
            domains = tuple(
                normalize_domain(d)
                for d in (item.get("domains") or [])
                if isinstance(d, str) and d.strip()
            )
            log = item.get("latestACMETaskLog") or {}
            if not log:
                status = "pending"
                err_msg = ""
            elif bool(log.get("isOk")):
                status = "succeeded"
                err_msg = ""
            else:
                status = "failed"
                err_msg = str(log.get("error") or "acme_task_failed")
            tasks.append(
                ACMETaskState(
                    task_id=int(item.get("id") or 0),
                    domains=domains,
                    status=status,
                    error_message=err_msg,
                )
            )
        return tasks

    async def _find_server_names(self, server_id: int) -> list[dict[str, Any]]:
        data = await self._call("/ServerService/findEnabledServer", {"serverId": server_id})
        server = data.get("server") or {}
        raw_json = server.get("serverNamesJSON")
        if not raw_json:
            return []
        if isinstance(raw_json, bytes):
            raw_json = raw_json.decode("utf-8")
        if isinstance(raw_json, str):
            parsed = json.loads(raw_json)
            return parsed if isinstance(parsed, list) else []
        return raw_json if isinstance(raw_json, list) else []

    async def ensure_domains_bound(self, cluster_id: str, domains: list[str]) -> None:
        server_id = self._settings.resolve_goedge_server_id(cluster_id)
        if server_id <= 0 or not domains:
            return
        targets = [normalize_domain(d) for d in domains if d.strip()]
        if not targets:
            return

        async with self._server_lock:
            existing = await self._find_server_names(server_id)
            present: set[str] = set()
            for entry in existing:
                name = normalize_domain(str(entry.get("name") or ""))
                if name:
                    present.add(name)
                for sub in entry.get("subNames") or []:
                    sub_norm = normalize_domain(str(sub or ""))
                    if sub_norm:
                        present.add(sub_norm)

            changed = False
            for dom in targets:
                if dom not in present:
                    existing.append({"name": dom, "type": "full", "subNames": []})
                    present.add(dom)
                    changed = True

            if changed:
                await self._call(
                    "/ServerService/updateServerNames",
                    {
                        "serverId": server_id,
                        "serverNamesJSON": json.dumps(existing, ensure_ascii=False).encode("utf-8").decode("utf-8"),
                    },
                )
                logger.info("Bound %d new domain(s) to GoEdge server %d", len(targets), server_id)

    async def ensure_certs_bound(self, cluster_id: str, cert_ids: list[int]) -> None:
        server_id = self._settings.resolve_goedge_server_id(cluster_id)
        unique_ids = sorted({int(cid) for cid in cert_ids if int(cid) > 0})
        if server_id <= 0 or not unique_ids:
            return

        async with self._server_lock:
            server_resp = await self._call("/ServerService/findEnabledServer", {"serverId": server_id})
            server = server_resp.get("server") or {}
            raw_https = server.get("httpsJSON")
            if isinstance(raw_https, bytes):
                raw_https = raw_https.decode("utf-8")
            https_cfg = json.loads(raw_https) if isinstance(raw_https, str) and raw_https else {}
            policy_ref = https_cfg.get("sslPolicyRef") or {}
            policy_id = int(policy_ref.get("sslPolicyId") or 0)
            if policy_id <= 0:
                logger.warning("GoEdge server %d has no SSLPolicy configured; skipping cert bind", server_id)
                return

            policy_resp = await self._call(
                "/SSLPolicyService/findEnabledSSLPolicyConfig",
                {"sslPolicyId": policy_id, "ignoreData": True},
            )
            raw_policy = policy_resp.get("sslPolicyJSON")
            if isinstance(raw_policy, bytes):
                raw_policy = raw_policy.decode("utf-8")
            policy = json.loads(raw_policy) if isinstance(raw_policy, str) and raw_policy else {}
            raw_refs = policy.get("certRefs") or []
            cert_refs = [dict(r) for r in raw_refs if isinstance(r, dict) and int(r.get("certId") or 0) > 0]
            existing_ids = {int(r["certId"]) for r in cert_refs if r.get("isOn", True)}
            added_ids = [cid for cid in unique_ids if cid not in existing_ids]
            if not added_ids:
                return
            for cid in added_ids:
                cert_refs.append({"isOn": True, "certId": cid})

            await self._call(
                "/SSLPolicyService/updateSSLPolicy",
                {
                    "sslPolicyId": policy_id,
                    "http2Enabled": bool(policy.get("http2Enabled", True)),
                    "http3Enabled": bool(policy.get("http3Enabled", False)),
                    "minVersion": str(policy.get("minVersion") or "TLS 1.2"),
                    "sslCertsJSON": json.dumps(cert_refs, ensure_ascii=False),
                    "hstsJSON": json.dumps(policy.get("hsts"), ensure_ascii=False),
                    "ocspIsOn": bool(policy.get("ocspIsOn", False)),
                    "clientAuthType": int(policy.get("clientAuthType") or 0),
                    "clientCACertsJSON": json.dumps(policy.get("clientCARefs") or [], ensure_ascii=False),
                    "cipherSuitesIsOn": bool(policy.get("cipherSuitesIsOn", False)),
                    "cipherSuites": policy.get("cipherSuites") or [],
                },
            )
            logger.info("Bound certificate(s) %s to GoEdge server %d SSLPolicy %d", added_ids, server_id, policy_id)

    async def remove_domains_bound(self, cluster_id: str, domains: list[str]) -> None:
        server_id = self._settings.resolve_goedge_server_id(cluster_id)
        if server_id <= 0 or not domains:
            return
        to_remove = {normalize_domain(d) for d in domains if d.strip()}
        if not to_remove:
            return

        async with self._server_lock:
            existing = await self._find_server_names(server_id)
            updated: list[dict[str, Any]] = []
            changed = False
            for entry in existing:
                name = normalize_domain(str(entry.get("name") or ""))
                if name and name in to_remove:
                    changed = True
                    continue
                sub_names = entry.get("subNames") or []
                if sub_names:
                    kept_subs = [s for s in sub_names if normalize_domain(str(s or "")) not in to_remove]
                    if len(kept_subs) != len(sub_names):
                        changed = True
                        entry = {**entry, "subNames": kept_subs}
                        if not name and not kept_subs:
                            continue
                updated.append(entry)

            if changed:
                await self._call(
                    "/ServerService/updateServerNames",
                    {
                        "serverId": server_id,
                        "serverNamesJSON": json.dumps(updated, ensure_ascii=False),
                    },
                )
                logger.info("Removed domain(s) from GoEdge server %d", server_id)

    async def _ensure_acme_user(self, email: str) -> int:
        data = await self._call("/ACMEUserService/listACMEUsers", {"offset": 0, "size": 200})
        users = data.get("acmeUsers") or []
        target_email = email.strip().lower()
        for user in users:
            if str(user.get("email") or "").strip().lower() == target_email:
                return int(user["id"])

        created = await self._call(
            "/ACMEUserService/createACMEUser",
            {
                "acmeProviderCode": self._settings.goedge_acme_provider_code,
                "email": target_email,
                "description": "Managed by cert-manager-goedge",
            },
        )
        user_id = int(created.get("acmeUserId") or 0)
        if user_id <= 0:
            raise ProviderError("GoEdge did not return a valid acmeUserId")
        return user_id

    async def trigger_http_issuance(
        self,
        cluster_id: str,
        domains: list[str],
        contact_email: str,
    ) -> None:
        normalized = [normalize_domain(d) for d in domains if d.strip()]
        if not normalized:
            return
        acme_user_id = await self._ensure_acme_user(contact_email)
        created = await self._call(
            "/ACMETaskService/createACMETask",
            {
                "acmeUserId": acme_user_id,
                "authType": "http",
                "domains": normalized,
                "autoRenew": self._settings.goedge_acme_auto_renew,
                "description": f"Luna managed ({cluster_id or 'default'})",
            },
        )
        task_id = int(created.get("acmeTaskId") or 0)
        if task_id > 0:
            await self._call("/ACMETaskService/runACMETask", {"acmeTaskId": task_id})
            logger.info("Triggered GoEdge HTTP-01 ACME task %d for %s", task_id, normalized)
