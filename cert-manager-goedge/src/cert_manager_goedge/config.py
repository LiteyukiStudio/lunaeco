from __future__ import annotations

import json

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "0.0.0.0"
    port: int = 8095
    log_level: str = "INFO"

    # Luna DevOps HMAC verification
    luna_signing_secret: str = ""
    luna_timestamp_skew_seconds: int = Field(default=300, ge=30, le=3600)

    # Provider selection: "goedge" (API AccessKey) or "goedge_web" (Admin Web Session)
    cert_provider: str = "goedge_web"

    # GoEdge HTTP API (AccessKey mode)
    goedge_api_base_url: str = "http://127.0.0.1:8004"
    goedge_access_key_type: str = "admin"
    goedge_access_key_id: str = ""
    goedge_access_key_secret: str = ""

    # GoEdge Web Admin (Session mode)
    goedge_web_base_url: str = ""
    goedge_web_username: str = ""
    goedge_web_password: str = ""

    goedge_api_timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    goedge_verify_tls: bool = True
    goedge_default_server_id: int = Field(default=0, ge=0)
    goedge_cluster_server_map: str = "{}"

    # ACME & certificate policy
    default_acme_email: str = ""
    goedge_acme_provider_code: str = "letsencrypt"
    goedge_acme_auto_renew: bool = True
    cert_expiring_warning_days: int = Field(default=7, ge=1, le=60)

    # DNS preflight check
    dns_check_enabled: bool = True
    dns_expected_cname_targets: str = ""
    dns_expected_node_ips: str = ""
    dns_check_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)

    @field_validator("goedge_api_base_url", "goedge_web_base_url")
    @classmethod
    def _strip_trailing_slash(cls, v: str) -> str:
        return v.strip().rstrip("/")

    def parsed_cluster_server_map(self) -> dict[str, int]:
        raw = self.goedge_cluster_server_map.strip()
        if not raw:
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            return {}
        return {str(k).strip(): int(v) for k, v in data.items() if str(k).strip()}

    def resolve_goedge_server_id(self, cluster_id: str) -> int:
        mapping = self.parsed_cluster_server_map()
        if cluster_id and cluster_id in mapping:
            return mapping[cluster_id]
        return self.goedge_default_server_id

    def expected_cname_targets(self) -> list[str]:
        return [
            item.strip().lower().rstrip(".")
            for item in self.dns_expected_cname_targets.split(",")
            if item.strip()
        ]

    def expected_node_ips(self) -> set[str]:
        return {item.strip() for item in self.dns_expected_node_ips.split(",") if item.strip()}
