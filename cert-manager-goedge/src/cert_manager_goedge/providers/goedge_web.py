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

from ..cert_match import CertRecord, cert_pattern_matches, find_best_covering_cert, normalize_domain
from ..config import Settings
from .base import ACMETaskState, ProviderError

logger = logging.getLogger(__name__)

_DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_TEA_DATA_START_RE = re.compile(r'"data"\s*:\s*\{')
_LOGIN_TOKEN_RE = re.compile(r'"token":"([^"]+)"')
_AUTH_EXPIRED_STATUSES = (301, 302, 303, 307, 401, 403)
_MAX_PAGES = 50


def _extract_tea_data(html: str) -> dict[str, Any]:
    decoder = json.JSONDecoder()
    for match in _TEA_DATA_START_RE.finditer(html):
        brace_idx = match.end() - 1
        try:
            obj, _ = decoder.raw_decode(html, brace_idx)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ProviderError("Failed to parse TeaWeb page data from GoEdge HTML response")


def _parse_json_response(resp: httpx.Response, context: str) -> dict[str, Any]:
    try:
        body = resp.json()
    except ValueError as exc:
        raise ProviderError(f"GoEdge Web {context} returned non-JSON response (HTTP {resp.status_code})") from exc
    if not isinstance(body, dict):
        raise ProviderError(f"GoEdge Web {context} returned unexpected JSON root type")
    return body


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
        self._acme_user_lock = asyncio.Lock()
        self._auth_epoch = 0
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._running_task_ids: set[int] = set()

    async def close(self) -> None:
        if self._background_tasks:
            pending_tasks = list(self._background_tasks)
            logger.info("Draining %d background ACME task(s) before shutdown...", len(pending_tasks))
            done, pending = await asyncio.wait(pending_tasks, timeout=15.0)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            _ = done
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

    async def _fetch_csrf_token(self) -> str:
        try:
            resp = await self._client.get(
                "/csrf/token",
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
        except httpx.HTTPError as exc:
            raise ProviderError(f"GoEdge Web CSRF token request error: {exc}") from exc
        if resp.status_code != 200:
            raise ProviderError(f"GoEdge Web CSRF token request failed: HTTP {resp.status_code}")
        body = _parse_json_response(resp, "GET /csrf/token")
        token = (body.get("data") or {}).get("token") or ""
        if not token:
            raise ProviderError("GoEdge Web returned empty CSRF token")
        return str(token)

    async def _ensure_logged_in(self, *, failed_epoch: int | None = None) -> int:
        if failed_epoch is None and self._auth_epoch > 0:
            return self._auth_epoch
        async with self._auth_lock:
            if failed_epoch is None and self._auth_epoch > 0:
                return self._auth_epoch
            if failed_epoch is not None and self._auth_epoch != failed_epoch:
                return self._auth_epoch

            username = self._settings.goedge_web_username.strip()
            password = self._settings.goedge_web_password
            if not username or not password:
                raise ProviderError("GOEDGE_WEB_USERNAME and GOEDGE_WEB_PASSWORD must be configured")

            try:
                page = await self._client.get("/")
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge Web login page unreachable: {exc}") from exc
            if page.status_code != 200:
                raise ProviderError(f"GoEdge Web login page returned HTTP {page.status_code}")

            match = _LOGIN_TOKEN_RE.search(page.text)
            if not match:
                # Already authenticated and redirected to dashboard HTML.
                if "signIn" not in page.text and "/servers" in page.text:
                    self._auth_epoch += 1
                    return self._auth_epoch
                raise ProviderError("GoEdge Web login page did not expose a login token")

            login_token = match.group(1)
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
            body = _parse_json_response(resp, "POST / (login)")
            if body.get("code") != 200:
                raise ProviderError(f"GoEdge Web login failed: {body.get('message', 'unknown error')}")
            if (body.get("data") or {}).get("requireOTP"):
                raise ProviderError("GoEdge Web account requires OTP; cannot authenticate automatically")
            self._auth_epoch += 1
            return self._auth_epoch

    async def _get_tea_page(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        failed_epoch: int | None = None
        for attempt in range(2):
            epoch = await self._ensure_logged_in(failed_epoch=failed_epoch)
            try:
                resp = await self._client.get(path, params=params)
            except httpx.HTTPError as exc:
                raise ProviderError(f"GoEdge Web GET {path} error: {exc}") from exc

            if resp.status_code in _AUTH_EXPIRED_STATUSES and attempt == 0:
                failed_epoch = epoch
                continue
            if resp.status_code != 200:
                raise ProviderError(f"GoEdge Web GET {path} returned HTTP {resp.status_code}")
            data = _extract_tea_data(resp.text)
            if data.get("menu") == "signIn" and attempt == 0:
                failed_epoch = epoch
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
        failed_epoch: int | None = None
        for attempt in range(2):
            epoch = await self._ensure_logged_in(failed_epoch=failed_epoch)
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

            if resp.status_code in _AUTH_EXPIRED_STATUSES and attempt == 0:
                failed_epoch = epoch
                continue
            if resp.status_code != 200:
                raise ProviderError(f"GoEdge Web POST {path} returned HTTP {resp.status_code}")
            body = _parse_json_response(resp, f"POST {path}")
            code = body.get("code")
            if code in (401, 403) and attempt == 0:
                failed_epoch = epoch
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
        for page in range(1, _MAX_PAGES + 1):
            data = await self._get_tea_page(
                "/servers/certs",
                params={"page": page},
            )
            raw_list = data.get("certs") or []
            if not raw_list:
                break
            added = 0
            for item in raw_list:
                cid = int(item.get("id") or 0)
                if cid <= 0 or cid in seen_ids:
                    continue
                seen_ids.add(cid)
                added += 1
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
                        cert_id=cid,
                        dns_names=dns_names,
                        not_after=not_after,
                        issuer=issuer,
                        is_on=bool(item.get("isOn", True)),
                    )
                )
            if added == 0:
                break
        return certs

    async def list_acme_tasks(self) -> list[ACMETaskState]:
        tasks: list[ACMETaskState] = []
        seen_ids: set[int] = set()
        for page in range(1, _MAX_PAGES + 1):
            data = await self._get_tea_page("/servers/certs/acme", params={"page": page})
            raw_list = data.get("tasks") or []
            if not raw_list:
                break
            added = 0
            for item in raw_list:
                tid = int(item.get("id") or 0)
                if tid <= 0 or tid in seen_ids:
                    continue
                seen_ids.add(tid)
                added += 1
                domains = tuple(
                    normalize_domain(str(d))
                    for d in (item.get("domains") or [])
                    if str(d).strip()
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
                        task_id=tid,
                        domains=domains,
                        status=status,
                        error_message=err_msg,
                    )
                )
            if added == 0:
                break
        return tasks

    async def _find_server_names(self, server_id: int) -> list[dict[str, Any]]:
        data = await self._get_tea_page(
            "/servers/server/settings/serverNames",
            params={"serverId": server_id},
        )
        if "serverNames" not in data:
            raise ProviderError(f"GoEdge Web server {server_id} page missing 'serverNames' field")
        raw = data["serverNames"]
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise ProviderError(f"GoEdge Web server {server_id} returned invalid 'serverNames' type")
        return raw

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

    async def _fetch_https_policy(self, server_id: int) -> tuple[dict[str, Any], dict[str, Any]]:
        data = await self._get_tea_page(
            "/servers/server/settings/https",
            params={"serverId": server_id},
        )
        https_config = data.get("httpsConfig")
        if not isinstance(https_config, dict):
            raise ProviderError(f"GoEdge Web server {server_id} page missing valid 'httpsConfig'")
        raw_policy = https_config.get("sslPolicy")
        if not isinstance(raw_policy, dict) or int(raw_policy.get("id") or 0) <= 0:
            raise ProviderError(
                f"GoEdge Web server {server_id} has no initialized HTTPS SSLPolicy; "
                "enable HTTPS on the server in GoEdge before attaching certificates"
            )
        ssl_policy = dict(raw_policy)
        ssl_policy.pop("certs", None)
        ssl_policy.pop("clientCACerts", None)
        return https_config, ssl_policy

    async def ensure_certs_bound(self, cluster_id: str, cert_ids: list[int]) -> None:
        unique_ids = sorted({int(cid) for cid in cert_ids if int(cid) > 0})
        if not unique_ids:
            return
        server_id = self._require_server_id(cluster_id)

        async with self._server_lock:
            https_config, ssl_policy = await self._fetch_https_policy(server_id)
            raw_refs = ssl_policy.get("certRefs") or []
            cert_refs: list[dict[str, Any]] = [
                dict(ref) for ref in raw_refs if isinstance(ref, dict) and int(ref.get("certId") or 0) > 0
            ]
            ref_by_id = {int(ref["certId"]): ref for ref in cert_refs}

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
                changed_ids,
                server_id,
                len(cert_refs),
            )

    async def _unbind_orphaned_certs_locked(
        self,
        server_id: int,
        removed: set[str],
        remaining: set[str],
    ) -> None:
        try:
            https_config, ssl_policy = await self._fetch_https_policy(server_id)
        except ProviderError as exc:
            logger.warning("Skipping orphaned cert unbind on server %d: %s", server_id, exc)
            return

        raw_refs = ssl_policy.get("certRefs") or []
        cert_refs = [dict(ref) for ref in raw_refs if isinstance(ref, dict) and int(ref.get("certId") or 0) > 0]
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

        ssl_policy["certRefs"] = kept_refs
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
            "Unbound orphaned certificate(s) %s from GoEdge Web server %d HTTPS policy",
            removed_cert_ids,
            server_id,
        )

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
                        # Preserve surviving subNames by promoting the first one instead of dropping the whole entry.
                        updated.append({**entry, "name": kept_subs[0], "subNames": kept_subs[1:]})
                    continue

                if len(kept_subs) != len(sub_names):
                    entry = {**entry, "subNames": kept_subs}
                if name or kept_subs:
                    updated.append(entry)

            if changed:
                await self._post_tea(
                    "/servers/server/settings/serverNames",
                    {
                        "serverId": str(server_id),
                        "serverNames": json.dumps(updated, ensure_ascii=False),
                    },
                )
                logger.info("Removed domain(s) %s from GoEdge Web server %d", sorted(to_remove), server_id)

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
            data = await self._post_tea("/servers/certs/acme/userOptions", {"platformUserId": "0"})
            for user in data.get("users") or []:
                if str(user.get("email") or "").strip().lower() != target_email:
                    continue
                user_provider = str(user.get("providerCode") or "").strip().lower()
                if user_provider and target_provider and user_provider != target_provider:
                    continue
                return int(user["id"])

            created = await self._post_tea(
                "/servers/certs/acme/users/createPopup",
                {
                    "providerCode": self._settings.goedge_acme_provider_code,
                    "email": target_email,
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
        self._require_server_id(cluster_id)
        target_set = set(normalized)

        # Deduplicate against existing pending/failed ACME tasks for the exact same domain set.
        existing_tasks = await self.list_acme_tasks()
        matching = [t for t in existing_tasks if set(t.domains) == target_set]
        if matching:
            latest = max(matching, key=lambda t: t.task_id)
            if latest.task_id in self._running_task_ids:
                logger.info(
                    "Reusing in-flight GoEdge Web ACME task %d for %s",
                    latest.task_id,
                    normalized,
                )
                return
            if latest.status in ("pending", "failed") and latest.task_id > 0:
                self._schedule_acme_task(cluster_id, latest.task_id, normalized)
                logger.info(
                    "Resuming/retrying existing GoEdge Web ACME task %d (status=%s) for %s",
                    latest.task_id,
                    latest.status,
                    normalized,
                )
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
        if task_id <= 0:
            raise ProviderError(f"GoEdge Web did not return a valid ACME taskId for {normalized}")

        self._schedule_acme_task(cluster_id, task_id, normalized)
        logger.info("Scheduled GoEdge Web HTTP-01 ACME task %d for %s", task_id, normalized)

    def _schedule_acme_task(self, cluster_id: str, task_id: int, domains: list[str]) -> None:
        self._running_task_ids.add(task_id)
        task = asyncio.create_task(self._run_acme_task(cluster_id, task_id, domains))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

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
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("GoEdge Web HTTP-01 ACME task %d failed for %s: %s", task_id, domains, exc)
        finally:
            self._running_task_ids.discard(task_id)
