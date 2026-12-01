"""Environment-driven settings for the API (see .env.example)."""

from __future__ import annotations

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from api.schemas import Severity


class ApiSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    api_host: str = "0.0.0.0"
    api_port: int = Field(default=8000, ge=1, le=65535)
    cors_origins: str = Field(default="http://localhost:3000", description="Comma-separated origins.")
    log_level: str = "INFO"

    discord_webhook_url: SecretStr = SecretStr("")
    alert_min_severity: Severity = Severity.HIGH
    discord_timeout_s: float = Field(default=5.0, gt=0)

    telemetry_interval_ms: int = Field(default=250, ge=50)
    incident_history: int = Field(default=500, ge=1)
    incident_merge_window_s: float = Field(
        default=10.0, ge=0, description="Repeat alerts (same type + CAN ID) within this window are merged."
    )
    diagnosis_queue_maxsize: int = Field(default=32, ge=1)
    ws_client_queue_size: int = Field(default=256, ge=8)

    agent_enabled: bool = True
    simulation_enabled: bool = True
    simulation_max_duration_s: float = Field(default=30.0, gt=0)
    kb_retry_s: float = Field(default=15.0, gt=0, description="Knowledge-base init retry interval.")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]
