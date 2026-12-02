from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..cert_match import CertRecord


class ProviderError(RuntimeError):
    """Raised when an upstream CDN / certificate provider call fails."""


@dataclass(frozen=True)
class ACMETaskState:
    task_id: int
    domains: tuple[str, ...]
    status: str  # "pending" | "failed" | "succeeded"
    error_message: str = ""


class CertProvider(Protocol):
    async def close(self) -> None: ...

    async def ping(self) -> None: ...

    async def list_certificates(self) -> list[CertRecord]: ...

    async def list_acme_tasks(self) -> list[ACMETaskState]: ...

    async def ensure_domains_bound(self, cluster_id: str, domains: list[str]) -> None: ...

    async def ensure_certs_bound(self, cluster_id: str, cert_ids: list[int]) -> None: ...

    async def remove_domains_bound(self, cluster_id: str, domains: list[str]) -> None: ...

    async def trigger_http_issuance(
        self,
        cluster_id: str,
        domains: list[str],
        contact_email: str,
    ) -> None: ...
