from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx

from ..cert_match import CertRecord, find_best_covering_cert, normalize_domain
from ..config import Settings
from .base import ACMETaskState, ProviderError

logger = logging.getLogger(__name__)

_DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_TEA_DATA_RE = re.compile(r'"data":(\{.*?\}),"module"', re.DOTALL)
_LOGIN_TOKEN_RE = re.compile(r'"token":"([^"]+)"')


def _extract_tea_data(html: str) -> dict[str, Any]:
    match = _TEA_DATA_RE.search(html)
    if not match:
        return {}
    try:
        data = json.loads(match.group(1))
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


class GoEdgeWebProvider:
    """GoEdge Web Admin (edge-admin) session-based provider.

    Uses standard TeaWeb login (username + MD5 password + CSRF token) to maintain
    an authenticated `geadsid` cookie session when GoEdge API AccessKey is unavailable.
    """

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._owns_client = client is None
        base_url = settings.goedge_web_base_url or settings.goedge_api_base_url
        self._client = client or httpx.AsyncClient(
            base_url=base_url,
            headers={"User-Agent": _DEFAULT_UA},
            timeout=settings.goedge_api_timeout_seconds,
            follow_redirects=False,
            verify=settings.goedge_verify_tls,
        )
        self._auth_lock = asyncio.Lock()
        self._server_lock = asyncio.Lock()
        self._logged_in = False
        self._background_tasks: set[asyncio.Task[Any]] = set()

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _fetch_csrf_token(self) -> str:
        resp = await self._client.get(
            "/csrf/token",
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        if resp.status_code != 200:
            raise ProviderError(f"GoEdge Web /csrf/token returned HTTP {resp.status_code}")
        body = resp.json()
        token = str((body.get("data") or {}).get("token") or "").strip()
        if not token:
            raise ProviderError("GoEdge Web returned empty csrfToken")
        return token

    async def _ensure_logged_in(self, force: bool = False) -> None:
        if self._logged_in and not force:
            return
        async with self._auth_lock:
            if self._logged_in and not force:
                return
            username = self._settings.goedge_web_username.strip()
            password = self._settings.goedge_web_password.strip()
            if not username or not password:
                raise ProviderError("GoEdge Web credentials (username/password) are not configured")
            try:
                page = await self._client.get("/")
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge Web login page error: {exc}") from exc
            if page.status_code != 200:
                raise ProviderError(f"GoEdge Web login page returned HTTP {page.status_code}")

            m = _LOGIN_TOKEN_RE.search(page.text)
            login_token = m.group(1) if m else ""
            csrf_token = await self._fetch_csrf_token()
            pw_md5 = hashlib.md5(password.encode("utf-8")).hexdigest()

            try:
                resp = await self._client.post(
                    "/",
                    headers={"X-Requested-With": "XMLHttpRequest"},
                    data={
                        "csrfToken": csrf_token,
                        "token": login_token,
                        "username": username,
                        "password": pw_md5,
                        "remember": "1",
                    },
                )
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge Web login submit error: {exc}") from exc

            if resp.status_code != 200:
                raise ProviderError(f"GoEdge Web login returned HTTP {resp.status_code}")
            body = resp.json()
            if body.get("code") != 200:
                raise ProviderError(f"GoEdge Web login failed: {body.get('message', 'unknown error')}")
            if (body.get("data") or {}).get("requireOTP"):
                raise ProviderError("GoEdge Web account requires OTP; cannot authenticate automatically")
            self._logged_in = True

    async def _get_tea_page(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        for attempt in range(2):
            await self._ensure_logged_in(force=(attempt == 1))
            try:
                resp = await self._client.get(path, params=params)
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge Web GET {path} error: {exc}") from exc

            if resp.status_code in (301, 302, 303, 307) and attempt == 0:
                self._logged_in = False
                continue
            if resp.status_code != 200:
                raise ProviderError(f"GoEdge Web GET {path} returned HTTP {resp.status_code}")
            data = _extract_tea_data(resp.text)
            if data.get("menu") == "signIn" and attempt == 0:
                self._logged_in = False
                continue
            return data
        raise ProviderError(f"GoEdge Web GET {path} failed after re-login")

    async def _post_tea(
        self,
        path: str,
        form_data: dict[str, Any] | list[tuple[str, str]],
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        for attempt in range(2):
            await self._ensure_logged_in(force=(attempt == 1))
            csrf_token = await self._fetch_csrf_token()
            headers = {"X-Requested-With": "XMLHttpRequest"}
            request_kwargs: dict[str, Any] = {
                "timeout": timeout or self._settings.goedge_api_timeout_seconds,
            }
            if isinstance(form_data, list):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                request_kwargs["content"] = urlencode(
                    [("csrfToken", csrf_token), *form_data]
                ).encode("utf-8")
            else:
                request_kwargs["data"] = {"csrfToken": csrf_token, **form_data}
            try:
                resp = await self._client.post(
                    path,
                    headers=headers,
                    **request_kwargs,
                )
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge Web POST {path} error: {exc}") from exc

            if resp.status_code in (301, 302, 401, 403) and attempt == 0:
                self._logged_in = False
                continue
            if resp.status_code != 200:
                raise ProviderError(f"GoEdge Web POST {path} returned HTTP {resp.status_code}")
            body = resp.json()
            code = body.get("code")
            if code in (401, 403) and attempt == 0:
                self._logged_in = False
                continue
            if code != 200:
                raise ProviderError(f"GoEdge Web POST {path} error ({code}): {body.get('message', '')}")
            return body.get("data") or {}
        raise ProviderError(f"GoEdge Web POST {path} failed after re-login")

    async def ping(self) -> None:
        await self._ensure_logged_in()

    async def list_certificates(self) -> list[CertRecord]:
        certs: list[CertRecord] = []
        seen_ids: set[int] = set()
        for page_num in range(1, 51):
            data = await self._get_tea_page(
                "/servers/certs",
                params={"type": "available", "page": page_num},
            )
            raw_list = data.get("certs") or []
            if not raw_list:
                break
            added = 0
            for item in raw_list:
                cert_id = int(item.get("id") or 0)
                if cert_id in seen_ids:
                    continue
                seen_ids.add(cert_id)
                added += 1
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
                        cert_id=cert_id,
                        dns_names=dns_names,
                        not_after=not_after,
                        issuer=issuer,
                        is_on=bool(item.get("isOn", True)),
                    )
                )
            if added == 0 or len(raw_list) < 10:
                break
        return certs

    async def list_acme_tasks(self) -> list[ACMETaskState]:
        data = await self._get_tea_page("/servers/certs/acme")
        raw_tasks = data.get("tasks") or []
        tasks: list[ACMETaskState] = []
        for item in raw_tasks:
            domains = tuple(
                normalize_domain(d)
                for d in (item.get("domains") or [])
                if isinstance(d, str) and d.strip()
            )
            log = item.get("log") or {}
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
        data = await self._get_tea_page(
            "/servers/server/settings/serverNames",
            params={"serverId": server_id},
        )
        raw = data.get("serverNames") or []
        return raw if isinstance(raw, list) else []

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

            added: list[str] = []
            for dom in targets:
                if dom not in present:
                    existing.append({"name": dom, "type": "full", "subNames": []})
                    present.add(dom)
                    added.append(dom)

            if added:
                await self._post_tea(
                    "/servers/server/settings/serverNames",
                    {
                        "serverId": str(server_id),
                        "serverNames": json.dumps(existing, ensure_ascii=False),
                    },
                )
                logger.info(
                    "Bound %d new domain(s) %s to GoEdge Web server %d (total=%d)",
                    len(added),
                    added,
                    server_id,
                    len(existing),
                )
            else:
                logger.info(
                    "Domain(s) %s already bound on GoEdge Web server %d (total=%d)",
                    targets,
                    server_id,
                    len(existing),
                )

    async def ensure_certs_bound(self, cluster_id: str, cert_ids: list[int]) -> None:
        server_id = self._settings.resolve_goedge_server_id(cluster_id)
        unique_ids = sorted({int(cid) for cid in cert_ids if int(cid) > 0})
        if server_id <= 0 or not unique_ids:
            return

        async with self._server_lock:
            data = await self._get_tea_page(
                "/servers/server/settings/https",
                params={"serverId": server_id},
            )
            https_config = data.get("httpsConfig") or {}
            if not isinstance(https_config, dict):
                raise ProviderError(f"GoEdge Web server {server_id} returned invalid httpsConfig")

            ssl_policy = dict(https_config.get("sslPolicy") or {})
            if not ssl_policy:
                ssl_policy = {
                    "id": 0,
                    "isOn": True,
                    "certRefs": [],
                    "http2Enabled": True,
                    "http3Enabled": False,
                    "minVersion": "TLS 1.2",
                    "ocspIsOn": False,
                    "clientAuthType": 0,
                    "clientCARefs": [],
                    "cipherSuitesIsOn": False,
                    "cipherSuites": [],
                }
            # Strip hydrated cert blobs; EdgeAdmin RunPost persists certRefs/clientCARefs.
            ssl_policy.pop("certs", None)
            ssl_policy.pop("clientCACerts", None)

            raw_refs = ssl_policy.get("certRefs") or []
            cert_refs: list[dict[str, Any]] = [
                dict(ref) for ref in raw_refs if isinstance(ref, dict) and int(ref.get("certId") or 0) > 0
            ]
            existing_ids = {int(ref["certId"]) for ref in cert_refs if ref.get("isOn", True)}
            added_ids: list[int] = []
            for cid in unique_ids:
                if cid not in existing_ids:
                    cert_refs.append({"isOn": True, "certId": cid})
                    existing_ids.add(cid)
                    added_ids.append(cid)

            if not added_ids:
                logger.info(
                    "Certificate(s) %s already bound to GoEdge Web server %d HTTPS policy",
                    unique_ids,
                    server_id,
                )
                return

            ssl_policy["certRefs"] = cert_refs
            ssl_policy["isOn"] = True
            addresses = https_config.get("addresses") or [{"protocol": "https", "portRange": "443"}]
            is_on = bool(https_config.get("isOn", True))

            await self._post_tea(
                "/servers/server/settings/https",
                {
                    "serverId": str(server_id),
                    "isOn": "1" if is_on else "0",
                    "addresses": json.dumps(addresses, ensure_ascii=False),
                    "sslPolicyJSON": json.dumps(ssl_policy, ensure_ascii=False),
                },
            )
            logger.info(
                "Bound certificate(s) %s to GoEdge Web server %d HTTPS policy (total=%d)",
                added_ids,
                server_id,
                len(cert_refs),
            )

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
                await self._post_tea(
                    "/servers/server/settings/serverNames",
                    {
                        "serverId": str(server_id),
                        "serverNames": json.dumps(updated, ensure_ascii=False),
                    },
                )
                logger.info("Removed domain(s) from GoEdge Web server %d", server_id)

    async def _ensure_acme_user(self, email: str) -> int:
        target_email = email.strip().lower()
        data = await self._post_tea("/servers/certs/acme/userOptions", {"platformUserId": "0"})
        for user in data.get("users") or []:
            if str(user.get("email") or "").strip().lower() == target_email:
                return int(user["id"])

        created = await self._post_tea(
            "/servers/certs/acme/users/createPopup",
            {
                "platformUserId": "0",
                "email": target_email,
                "providerCode": self._settings.goedge_acme_provider_code,
                "accountId": "0",
                "description": "Managed by cert-manager-goedge",
            },
        )
        acme_user = created.get("acmeUser") or {}
        user_id = int(acme_user.get("id") or 0)
        if user_id <= 0:
            raise ProviderError("GoEdge Web did not return a valid acmeUser.id")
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
        form_items: list[tuple[str, str]] = [
            ("platformUserId", "0"),
            ("authType", "http"),
            ("acmeUserId", str(acme_user_id)),
            ("dnsProviderId", "0"),
            ("dnsDomain", ""),
            ("autoRenew", "1" if self._settings.goedge_acme_auto_renew else "0"),
            ("taskId", "0"),
            ("authURL", ""),
        ]
        for dom in normalized:
            form_items.append(("domains", dom))

        created = await self._post_tea("/servers/certs/acme/create", form_items)
        task_id = int(created.get("taskId") or 0)
        if task_id > 0:
            task = asyncio.create_task(self._run_acme_task(cluster_id, task_id, normalized))
            self._background_tasks.add(task)
            task.add_done_callback(self._background_tasks.discard)
            logger.info("Scheduled GoEdge Web HTTP-01 ACME task %d for %s", task_id, normalized)

    async def _run_acme_task(self, cluster_id: str, task_id: int, domains: list[str]) -> None:
        try:
            await self._post_tea(
                "/servers/certs/acme/run",
                {"taskId": str(task_id)},
                timeout=max(self._settings.goedge_api_timeout_seconds, 90.0),
            )
            logger.info("Completed GoEdge Web HTTP-01 ACME task %d for %s", task_id, domains)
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
        except Exception as exc:  # noqa: BLE001
            logger.warning("GoEdge Web HTTP-01 ACME task %d failed for %s: %s", task_id, domains, exc)
