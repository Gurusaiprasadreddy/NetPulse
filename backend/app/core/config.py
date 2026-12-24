"""Application settings loaded from environment variables and .env files."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import quote_plus

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Strongly typed NetPulse configuration without hardcoded credentials."""

    model_config = SettingsConfigDict(
        env_file=str(DEFAULT_ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "NetPulse"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    log_level: str = "INFO"

    sample_data_mode: bool = False
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Capture & metadata storage safety bounds
    authorized_interfaces: str = ""
    capture_queue_max_size: int = Field(default=50000, ge=100)
    db_batch_size: int = Field(default=500, ge=10)
    max_endpoints_per_window: int = Field(default=500, ge=10)

    # Browser-facing safety: hostnames this API answers to (blocks DNS-rebinding attacks)
    allowed_hosts: str = "localhost,127.0.0.1"
    # Set a password to require a login. Needed before opening NetPulse to other computers.
    app_password: str = ""
    login_hours: int = Field(default=12, ge=1, le=720)
    pcap_max_mb: int = Field(default=100, ge=1)
    pcap_max_packets: int = Field(default=200_000, ge=1)

    # Rule-based detection thresholds (all counted over a sliding 10-second window)
    rule_port_scan_ports: int = Field(default=15, ge=2)
    rule_host_sweep_hosts: int = Field(default=20, ge=2)
    rule_syn_flood_syns: int = Field(default=200, ge=10)
    rule_icmp_flood_echoes: int = Field(default=200, ge=10)
    rule_dns_burst_queries: int = Field(default=100, ge=10)
    rule_spike_min_bytes_per_s: int = Field(default=1_000_000, ge=1000)
    alert_cooldown_seconds: int = Field(default=60, ge=1)

    # Alerts outside the dashboard. Each channel is off until its settings are filled in.
    notify_min_severity: Literal["low", "medium", "high", "critical"] = "medium"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_tls: bool = True
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    alert_email_to: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    # Active network-health probes. "gateway" is resolved to your router automatically.
    health_monitor_enabled: bool = True
    health_interval_seconds: int = Field(default=15, ge=5)
    health_targets: str = "gateway,icmp:1.1.1.1,icmp:8.8.8.8,tcp:1.1.1.1:443,dns:example.com"

    # PostgreSQL settings (must be provided via environment or .env)
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "netpulse"
    postgres_user: str = ""
    postgres_password: str = ""
    database_url: str | None = None

    # Configurable database retention policy (days)
    retention_metrics_1s_days: int = Field(default=7, ge=1)
    retention_metrics_1m_days: int = Field(default=30, ge=1)
    retention_endpoint_stats_days: int = Field(default=14, ge=1)
    retention_health_checks_days: int = Field(default=30, ge=1)
    retention_alerts_days: int = Field(default=90, ge=1)

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_host_list(self) -> list[str]:
        """Parse comma-separated hostnames accepted in the HTTP Host header."""
        return [host.strip() for host in self.allowed_hosts.split(",") if host.strip()]

    @property
    def health_target_list(self) -> list[str]:
        """Parse comma-separated probe targets."""
        return [target.strip() for target in self.health_targets.split(",") if target.strip()]

    @property
    def authorized_interface_list(self) -> list[str]:
        """Parse optional comma-separated authorized interface allowlist."""
        return [iface.strip() for iface in self.authorized_interfaces.split(",") if iface.strip()]

    @property
    def effective_database_url(self) -> str | None:
        """Return configured async PostgreSQL URL, or None if credentials are unset."""
        if self.database_url:
            return self.database_url
        if not self.postgres_user or not self.postgres_password:
            return None
        encoded_user = quote_plus(self.postgres_user)
        encoded_password = quote_plus(self.postgres_password)
        return (
            f"postgresql+asyncpg://{encoded_user}:{encoded_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def retention_policy(self) -> dict[str, int]:
        """Expose configured retention days per data category."""
        return {
            "metrics_1s_days": self.retention_metrics_1s_days,
            "metrics_1m_days": self.retention_metrics_1m_days,
            "endpoint_stats_days": self.retention_endpoint_stats_days,
            "health_checks_days": self.retention_health_checks_days,
            "alerts_days": self.retention_alerts_days,
        }


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
