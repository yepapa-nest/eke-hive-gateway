from __future__ import annotations

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRET_MARKERS = ("change_me", "change-me", "dev-pepper", "dev-hmac", "example", "secret-here")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gateway_host: str = "127.0.0.1"
    gateway_port: int = 8098
    gateway_role: str = "all"  # all | edge | admin
    gateway_node_id: str = "gateway-1"
    gateway_public_url: str = "http://localhost:8098"

    database_url: str = "postgresql://eke_hive_gateway:change_me@127.0.0.1:5432/eke_hive_gateway"
    redis_url: str = "redis://127.0.0.1:6379/0"

    default_upstream_url: str = "http://127.0.0.1:8001"
    default_worker_id: str = "worker-1"
    default_worker_name: str = "Primary Eke Hive Worker"

    identity_pepper: str = ""
    key_issue_hmac_secret: str = ""
    key_issue_require_hmac: bool = True
    key_issue_rate_limit_per_min: int = 30
    key_issue_daily_new_accounts_per_ip: int = 10

    # Hardware attestation (Android Keystore Key Attestation & iOS App Attest / DeviceCheck)
    attestation_challenge_ttl_s: int = 120
    attestation_allow_unlocked_bootloader: bool = False
    android_allowed_packages: str = ""
    android_allowed_cert_sha256: str = ""
    ios_allowed_app_ids: str = ""
    ios_allow_dev_attest: bool = False
    apple_devicecheck_key_path: str = ""
    apple_team_id: str = ""
    apple_key_id: str = ""
    apple_devicecheck_use_sandbox: bool = False

    # Comma-separated list of admin emails allowed via reverse-proxy headers (e.g. oauth2-proxy)
    admin_allowed_email: str = ""
    admin_trust_proxy_email: bool = True
    admin_internal_token: str = ""

    google_allowed_client_ids: str = ""

    # Reverse-proxy & request guardrails
    trust_proxy_headers: bool = True
    max_request_body_bytes: int = 26_214_400  # 25 MiB
    allow_insecure_defaults: bool = False

    upstream_connect_timeout_s: float = 10.0
    upstream_read_timeout_s: float = 900.0
    slot_ttl_s: int = 900
    reservation_ttl_s: int = 1200
    reservation_reaper_interval_s: float = 60.0
    worker_poll_interval_s: float = 10.0

    log_dir: str = "logs"
    log_retention_days: int = 30

    @property
    def google_client_id_list(self) -> list[str]:
        return [x.strip() for x in self.google_allowed_client_ids.split(",") if x.strip()]

    @property
    def admin_allowed_email_set(self) -> set[str]:
        return {x.strip().lower() for x in self.admin_allowed_email.split(",") if x.strip()}

    @property
    def android_allowed_package_set(self) -> set[str]:
        return {x.strip() for x in self.android_allowed_packages.split(",") if x.strip()}

    @property
    def android_allowed_cert_sha256_set(self) -> set[str]:
        return {x.strip().lower().replace(":", "") for x in self.android_allowed_cert_sha256.split(",") if x.strip()}

    @property
    def ios_allowed_app_id_set(self) -> set[str]:
        return {x.strip() for x in self.ios_allowed_app_ids.split(",") if x.strip()}

    @property
    def apple_devicecheck_configured(self) -> bool:
        return bool(
            self.apple_devicecheck_key_path.strip()
            and self.apple_team_id.strip()
            and self.apple_key_id.strip()
        )

    def validate_security(self) -> None:
        """Fail fast at startup when required production secrets or admin controls are missing."""
        if self.allow_insecure_defaults:
            return

        def _is_weak(val: str) -> bool:
            s = (val or "").strip()
            if len(s) < 16:
                return True
            low = s.lower()
            return any(m in low for m in _WEAK_SECRET_MARKERS)

        if _is_weak(self.identity_pepper):
            raise RuntimeError(
                "IDENTITY_PEPPER must be set to a strong secret (>=16 chars). "
                "Set ALLOW_INSECURE_DEFAULTS=true only for local development/testing."
            )
        role = self.gateway_role.strip().lower()
        if role in ("all", "edge") and self.key_issue_require_hmac and _is_weak(self.key_issue_hmac_secret):
            raise RuntimeError(
                "KEY_ISSUE_HMAC_SECRET must be set to a strong secret (>=16 chars) when KEY_ISSUE_REQUIRE_HMAC=true."
            )
        if role in ("all", "admin"):
            has_email = self.admin_trust_proxy_email and bool(self.admin_allowed_email_set)
            has_token = not _is_weak(self.admin_internal_token)
            if not has_email and not has_token:
                raise RuntimeError(
                    "Admin role requires ADMIN_ALLOWED_EMAIL (with ADMIN_TRUST_PROXY_EMAIL=true) "
                    "or a strong ADMIN_INTERNAL_TOKEN (>=16 chars)."
                )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
