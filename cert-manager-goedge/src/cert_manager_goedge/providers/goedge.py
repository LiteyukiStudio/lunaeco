from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from ..cert_match import CertRecord, cert_pattern_matches, find_best_covering_cert, normalize_domain
from ..config import Settings
from .base import ACMETaskState, ProviderError

logger = logging.getLogger(__name__)
_PAGE_SIZE = 200
_MAX_PAGES = 50


def _parse_json_response(resp: httpx.Response, path: str) -> dict[str, Any]:
    try:
        body = resp.json()
    except ValueError as exc:
        raise ProviderError(f"GoEdge API {path} returned non-JSON response (HTTP {resp.status_code})") from exc
    if not isinstance(body, dict):
        raise ProviderError(f"GoEdge API {path} returned unexpected JSON root type")
    return body


class GoEdgeProvider:
    """Async client for GoEdge HTTP API (APINode)."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=settings.goedge_api_base_url,
            timeout=settings.goedge_api_timeout_seconds,
            verify=settings.goedge_verify_tls,
        )
        self._token: str = ""
        self._token_expires_at: float = 0.0
        self._auth_epoch: int = 0
        self._token_lock = asyncio.Lock()
        self._server_lock = asyncio.Lock()
        self._acme_user_lock = asyncio.Lock()
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._running_task_ids: set[int] = set()

    async def close(self) -> None:
        if self._background_tasks:
            pending_tasks = list(self._background_tasks)
            logger.info("Draining %d background ACME task(s) before shutdown...", len(pending_tasks))
            _, pending = await asyncio.wait(pending_tasks, timeout=15.0)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        if self._owns_client:
            await self._client.aclose()

    def _require_server_id(self, cluster_id: str) -> int:
        server_id = self._settings.resolve_goedge_server_id(cluster_id)
        if server_id <= 0:
            raise ProviderError(
                f"No GoEdge serverId configured for cluster {cluster_id!r} "
                "(set GOEDGE_CLUSTER_SERVER_MAP or GOEDGE_DEFAULT_SERVER_ID)"
            )
        return server_id

    async def _ensure_token(self, *, failed_epoch: int | None = None) -> tuple[str, int]:
        now = time.time()
        if failed_epoch is None and self._token and now < self._token_expires_at - 60:
            return self._token, self._auth_epoch
        async with self._token_lock:
            now = time.time()
            if failed_epoch is None and self._token and now < self._token_expires_at - 60:
                return self._token, self._auth_epoch
            if failed_epoch is not None and self._auth_epoch != failed_epoch and self._token:
                return self._token, self._auth_epoch

            if not self._settings.goedge_access_key_id or not self._settings.goedge_access_key_secret:
                raise ProviderError("GOEDGE_ACCESS_KEY_ID and GOEDGE_ACCESS_KEY_SECRET must be configured")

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

            body = _parse_json_response(resp, "/APIAccessTokenService/getAPIAccessToken")
            if body.get("code") != 200:
                raise ProviderError(f"GoEdge token rejected: {body.get('message', 'unknown error')}")
            data = body.get("data") or {}
            token = data.get("token") or ""
            expires_at = float(data.get("expiresAt") or (now + 3600))
            if not token:
                raise ProviderError("GoEdge token endpoint returned empty token")
            self._token = token
            self._token_expires_at = expires_at
            self._auth_epoch += 1
            return self._token, self._auth_epoch

    async def _call(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        failed_epoch: int | None = None
        for attempt in range(2):
            token, epoch = await self._ensure_token(failed_epoch=failed_epoch)
            try:
                resp = await self._client.post(
                    path,
                    json=payload or {},
                    headers={"X-Edge-Access-Token": token},
                    timeout=timeout or self._settings.goedge_api_timeout_seconds,
                )
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge API {path} request error: {exc}") from exc

            if resp.status_code in (401, 403) and attempt == 0:
                failed_epoch = epoch
                continue
            if resp.status_code != 200:
                raise ProviderError(f"GoEdge API {path} returned HTTP {resp.status_code}")

            body = _parse_json_response(resp, path)
            code = body.get("code")
            if code in (401, 403) and attempt == 0:
                failed_epoch = epoch
                continue
            if code != 200:
                raise ProviderError(f"GoEdge API {path} error ({code}): {body.get('message', '')}")
            return body.get("data") or {}
        raise ProviderError(f"GoEdge API {path} authentication failed after retry")

    async def ping(self) -> None:
        await self._ensure_token()

    async def list_certificates(self) -> list[CertRecord]:
        certs: list[CertRecord] = []
        offset = 0
        for _ in range(_MAX_PAGES):
            data = await self._call(
                "/SSLCertService/listSSLCerts",
                {"offset": offset, "size": _PAGE_SIZE},
            )
            raw_json = data.get("sslCertsJSON")
            if not raw_json:
                break
            if isinstance(raw_json, bytes):
                raw_json = raw_json.decode("utf-8")
            items = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
            if not items:
                break
            for item in items:
                dns_names = tuple(
                    normalize_domain(str(d))
                    for d in (item.get("dnsNames") or [])
                    if str(d).strip()
                )
                end_ts = int(item.get("timeEndAt") or 0)
                not_after = datetime.fromtimestamp(end_ts, tz=UTC) if end_ts > 0 else None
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
            if len(items) < _PAGE_SIZE:
                break
            offset += _PAGE_SIZE
        return certs

    async def list_acme_tasks(self) -> list[ACMETaskState]:
        tasks: list[ACMETaskState] = []
        offset = 0
        for _ in range(_MAX_PAGES):
            data = await self._call(
                "/ACMETaskService/listEnabledACMETasks",
                {"offset": offset, "size": _PAGE_SIZE},
            )
            raw_items = data.get("acmeTasks") or []
            if not raw_items:
                break
            for item in raw_items:
                domains = tuple(
                    normalize_domain(str(d))
                    for d in (item.get("domains") or [])
                    if str(d).strip()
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
            if len(raw_items) < _PAGE_SIZE:
                break
            offset += _PAGE_SIZE
        return tasks

    async def _find_server_names(self, server_id: int) -> list[dict[str, Any]]:
        data = await self._call("/ServerService/findEnabledServer", {"serverId": server_id})
        server = data.get("server")
        if not isinstance(server, dict):
            raise ProviderError(f"GoEdge server {server_id} not found")
        raw_json = server.get("serverNamesJSON")
        if not raw_json:
            return []
        if isinstance(raw_json, bytes):
            raw_json = raw_json.decode("utf-8")
        if isinstance(raw_json, str):
            parsed = json.loads(raw_json)
            if not isinstance(parsed, list):
                raise ProviderError(f"GoEdge server {server_id} returned invalid serverNamesJSON")
            return parsed
        if not isinstance(raw_json, list):
            raise ProviderError(f"GoEdge server {server_id} returned invalid serverNames")
        return raw_json

    async def ensure_domains_bound(self, cluster_id: str, domains: list[str]) -> None:
        if not domains:
            return
        server_id = self._require_server_id(cluster_id)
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

            added: list[str] = []
            for dom in targets:
                if dom not in present:
                    existing.append({"name": dom, "type": "full", "subNames": []})
                    present.add(dom)
                    added.append(dom)

            if added:
                await self._call(
                    "/ServerService/updateServerNames",
                    {
                        "serverId": server_id,
                        "serverNamesJSON": json.dumps(existing, ensure_ascii=False),
                    },
                )
                logger.info("Bound %d new domain(s) %s to GoEdge server %d", len(added), added, server_id)

    async def _fetch_ssl_policy(self, server_id: int) -> tuple[int, dict[str, Any]]:
        server_resp = await self._call("/ServerService/findEnabledServer", {"serverId": server_id})
        server = server_resp.get("server") or {}
        raw_https = server.get("httpsJSON")
        if isinstance(raw_https, bytes):
            raw_https = raw_https.decode("utf-8")
        https_cfg = json.loads(raw_https) if isinstance(raw_https, str) and raw_https else {}
        policy_ref = https_cfg.get("sslPolicyRef") or {}
        policy_id = int(policy_ref.get("sslPolicyId") or 0)
        if policy_id <= 0:
            raise ProviderError(f"GoEdge server {server_id} has no SSLPolicy configured")

        policy_resp = await self._call(
            "/SSLPolicyService/findEnabledSSLPolicyConfig",
            {"sslPolicyId": policy_id, "ignoreData": True},
        )
        raw_policy = policy_resp.get("sslPolicyJSON")
        if isinstance(raw_policy, bytes):
            raw_policy = raw_policy.decode("utf-8")
        if not raw_policy:
            raise ProviderError(f"GoEdge SSLPolicy {policy_id} returned empty sslPolicyJSON")
        policy = json.loads(raw_policy) if isinstance(raw_policy, str) else raw_policy
        if not isinstance(policy, dict):
            raise ProviderError(f"GoEdge SSLPolicy {policy_id} returned invalid JSON")
        return policy_id, policy

    async def _update_ssl_policy_refs(
        self,
        policy_id: int,
        policy: dict[str, Any],
        cert_refs: list[dict[str, Any]],
    ) -> None:
        hsts = policy.get("hsts")
        await self._call(
            "/SSLPolicyService/updateSSLPolicy",
            {
                "sslPolicyId": policy_id,
                "http2Enabled": bool(policy.get("http2Enabled", True)),
                "http3Enabled": bool(policy.get("http3Enabled", False)),
                "minVersion": str(policy.get("minVersion") or "TLS 1.2"),
                "sslCertsJSON": json.dumps(cert_refs, ensure_ascii=False),
                "hstsJSON": json.dumps(hsts, ensure_ascii=False) if hsts is not None else "",
                "ocspIsOn": bool(policy.get("ocspIsOn", False)),
                "clientAuthType": int(policy.get("clientAuthType") or 0),
                "clientCACertsJSON": json.dumps(policy.get("clientCARefs") or [], ensure_ascii=False),
                "cipherSuitesIsOn": bool(policy.get("cipherSuitesIsOn", False)),
                "cipherSuites": policy.get("cipherSuites") or [],
            },
        )

    async def ensure_certs_bound(self, cluster_id: str, cert_ids: list[int]) -> None:
        unique_ids = sorted({int(cid) for cid in cert_ids if int(cid) > 0})
        if not unique_ids:
            return
        server_id = self._require_server_id(cluster_id)

        async with self._server_lock:
            policy_id, policy = await self._fetch_ssl_policy(server_id)
            raw_refs = policy.get("certRefs") or []
            cert_refs = [dict(r) for r in raw_refs if isinstance(r, dict) and int(r.get("certId") or 0) > 0]
            ref_by_id = {int(r["certId"]): r for r in cert_refs}

            changed_ids: list[int] = []
            for cid in unique_ids:
                existing_ref = ref_by_id.get(cid)
                if existing_ref is not None:
                    if not existing_ref.get("isOn", True):
                        existing_ref["isOn"] = True
                        changed_ids.append(cid)
                else:
                    new_ref = {"isOn": True, "certId": cid}
                    cert_refs.append(new_ref)
                    ref_by_id[cid] = new_ref
                    changed_ids.append(cid)

            if not changed_ids:
                return

            await self._update_ssl_policy_refs(policy_id, policy, cert_refs)
            logger.info("Bound certificate(s) %s to GoEdge server %d SSLPolicy %d", changed_ids, server_id, policy_id)

    async def _unbind_orphaned_certs_locked(
        self,
        server_id: int,
        removed: set[str],
        remaining: set[str],
    ) -> None:
        try:
            policy_id, policy = await self._fetch_ssl_policy(server_id)
        except ProviderError as exc:
            logger.warning("Skipping orphaned cert unbind on server %d: %s", server_id, exc)
            return

        raw_refs = policy.get("certRefs") or []
        cert_refs = [dict(r) for r in raw_refs if isinstance(r, dict) and int(r.get("certId") or 0) > 0]
        if not cert_refs:
            return

        certs = await self.list_certificates()
        cert_by_id = {c.cert_id: c for c in certs}
        kept_refs: list[dict[str, Any]] = []
        removed_cert_ids: list[int] = []
        for ref in cert_refs:
            cid = int(ref["certId"])
            cert = cert_by_id.get(cid)
            if cert is None:
                kept_refs.append(ref)
                continue
            covers_removed = any(cert_pattern_matches(p, d) for p in cert.dns_names for d in removed)
            covers_remaining = any(cert_pattern_matches(p, d) for p in cert.dns_names for d in remaining)
            if covers_removed and not covers_remaining:
                removed_cert_ids.append(cid)
                continue
            kept_refs.append(ref)

        if not removed_cert_ids:
            return

        await self._update_ssl_policy_refs(policy_id, policy, kept_refs)
        logger.info("Unbound orphaned certificate(s) %s from GoEdge server %d SSLPolicy %d", removed_cert_ids, server_id, policy_id)

    async def remove_domains_bound(self, cluster_id: str, domains: list[str]) -> None:
        if not domains:
            return
        server_id = self._require_server_id(cluster_id)
        to_remove = {normalize_domain(d) for d in domains if d.strip()}
        if not to_remove:
            return

        async with self._server_lock:
            existing = await self._find_server_names(server_id)
            updated: list[dict[str, Any]] = []
            changed = False
            for entry in existing:
                name = normalize_domain(str(entry.get("name") or ""))
                sub_names = list(entry.get("subNames") or [])
                kept_subs = [s for s in sub_names if normalize_domain(str(s or "")) not in to_remove]
                if len(kept_subs) != len(sub_names):
                    changed = True

                if name and name in to_remove:
                    changed = True
                    if kept_subs:
                        updated.append({**entry, "name": kept_subs[0], "subNames": kept_subs[1:]})
                    continue

                if len(kept_subs) != len(sub_names):
                    entry = {**entry, "subNames": kept_subs}
                if name or kept_subs:
                    updated.append(entry)

            if changed:
                await self._call(
                    "/ServerService/updateServerNames",
                    {
                        "serverId": server_id,
                        "serverNamesJSON": json.dumps(updated, ensure_ascii=False),
                    },
                )
                logger.info("Removed domain(s) %s from GoEdge server %d", sorted(to_remove), server_id)

            remaining: set[str] = set()
            for entry in updated:
                n = normalize_domain(str(entry.get("name") or ""))
                if n:
                    remaining.add(n)
                for s in entry.get("subNames") or []:
                    sn = normalize_domain(str(s or ""))
                    if sn:
                        remaining.add(sn)
            await self._unbind_orphaned_certs_locked(server_id, to_remove, remaining)

    async def _ensure_acme_user(self, email: str) -> int:
        target_email = email.strip().lower()
        target_provider = self._settings.goedge_acme_provider_code.strip().lower()
        async with self._acme_user_lock:
            offset = 0
            for _ in range(_MAX_PAGES):
                data = await self._call("/ACMEUserService/listACMEUsers", {"offset": offset, "size": _PAGE_SIZE})
                users = data.get("acmeUsers") or []
                for user in users:
                    if str(user.get("email") or "").strip().lower() != target_email:
                        continue
                    user_provider = str(user.get("providerCode") or "").strip().lower()
                    if user_provider and target_provider and user_provider != target_provider:
                        continue
                    return int(user["id"])
                if len(users) < _PAGE_SIZE:
                    break
                offset += _PAGE_SIZE

            created = await self._call(
                "/ACMEUserService/createACMEUser",
                {
                    "providerCode": self._settings.goedge_acme_provider_code,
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
        self._require_server_id(cluster_id)
        target_set = set(normalized)

        existing_tasks = await self.list_acme_tasks()
        matching = [t for t in existing_tasks if set(t.domains) == target_set]
        if matching:
            latest = max(matching, key=lambda t: t.task_id)
            if latest.task_id in self._running_task_ids:
                logger.info("Reusing in-flight GoEdge ACME task %d for %s", latest.task_id, normalized)
                return
            if latest.status in ("pending", "failed") and latest.task_id > 0:
                self._schedule_acme_task(cluster_id, latest.task_id, normalized)
                logger.info(
                    "Resuming/retrying existing GoEdge ACME task %d (status=%s) for %s",
                    latest.task_id,
                    latest.status,
                    normalized,
                )
                return

        acme_user_id = await self._ensure_acme_user(contact_email)
        created = await self._call(
            "/ACMETaskService/createACMETask",
            {
                "acmeUserId": acme_user_id,
                "authType": "http",
                "domains": normalized,
                "autoRenew": self._settings.goedge_acme_auto_renew,
            },
        )
        task_id = int(created.get("acmeTaskId") or 0)
        if task_id <= 0:
            raise ProviderError(f"GoEdge did not return a valid acmeTaskId for {normalized}")

        self._schedule_acme_task(cluster_id, task_id, normalized)
        logger.info("Scheduled GoEdge HTTP-01 ACME task %d for %s", task_id, normalized)

    def _schedule_acme_task(self, cluster_id: str, task_id: int, domains: list[str]) -> None:
        self._running_task_ids.add(task_id)
        task = asyncio.create_task(self._run_acme_task(cluster_id, task_id, domains))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _run_acme_task(self, cluster_id: str, task_id: int, domains: list[str]) -> None:
        try:
            await self._call(
                "/ACMETaskService/runACMETask",
                {"acmeTaskId": task_id},
                timeout=max(self._settings.goedge_api_timeout_seconds, 90.0),
            )
            logger.info("Completed GoEdge HTTP-01 ACME task %d for %s", task_id, domains)
            certs = await self.list_certificates()
            now = datetime.now(UTC)
            cert_ids: list[int] = []
            for dom in domains:
                cert, _, status = find_best_covering_cert(
                    dom,
                    certs,
                    now=now,
                    warning_days=self._settings.cert_expiring_warning_days,
                )
                if cert is not None and status in ("ready", "degraded"):
                    cert_ids.append(cert.cert_id)
            if cert_ids:
                await self.ensure_certs_bound(cluster_id, cert_ids)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("GoEdge HTTP-01 ACME task %d failed for %s: %s", task_id, domains, exc)
        finally:
            self._running_task_ids.discard(task_id)
