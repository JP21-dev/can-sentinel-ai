"""Environment-driven settings for the Fast-Path IDS (see .env.example)."""

from __future__ import annotations

from pathlib import Path
from typing import Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[1]


class IDSSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    can_interface: str = "socketcan"
    can_channel: str = "vcan0"
    can_bitrate: int = Field(default=500_000, gt=0, description="Nominal bitrate for bus-load %.")
    dbc_path: Path = REPO_ROOT / "data" / "sample.dbc"

    ids_frame_buffer_size: int = Field(default=100, ge=2)
    ids_context_frames: int = Field(default=50, ge=0, description="Frames kept before AND after a trigger.")
    ids_context_timeout_s: float = Field(default=2.0, gt=0)
    ids_baseline_seconds: float = Field(default=5.0, gt=0)
    ids_rate_spike_factor: float = Field(default=2.5, gt=1.0)
    ids_heartbeat_timeout_factor: float = Field(default=3.0, gt=1.0)
    ids_alert_cooldown_s: float = Field(default=1.0, ge=0)
    ids_tick_ms: int = Field(default=20, ge=1, description="Period of the timeout/window housekeeping task.")
    ids_window_ms: int = Field(default=100, ge=10)
    ids_event_queue_maxsize: int = Field(default=256, ge=1)
    ids_isoforest_enabled: bool = True
    ids_isoforest_contamination: float = Field(default=0.01, gt=0, le=0.5)
    ids_isoforest_random_state: int = 42

    @model_validator(mode="after")
    def _buffer_holds_context(self) -> Self:
        if self.ids_frame_buffer_size < self.ids_context_frames + 1:
            raise ValueError("ids_frame_buffer_size must be >= ids_context_frames + 1")
        return self
