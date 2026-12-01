"""Shared Pydantic v2 models used across the Fast Path, Slow Path, and API.

Per CLAUDE.md, shared models live here and are imported (never redefined) elsewhere.
This module intentionally has no dependency on python-can so it stays importable by
every tier (including the API and the future AI agent).
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})*$")

DetailValue = bool | int | float | str | list[int] | list[str] | None


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertType(StrEnum):
    """Categories of Fast-Path detections."""

    UNKNOWN_ID = "unknown_id"
    RATE_SPIKE = "rate_spike"
    DLC_MISMATCH = "dlc_mismatch"
    IMPOSSIBLE_SIGNAL = "impossible_signal"
    MISSING_PERIODIC = "missing_periodic"
    ERROR_FRAME = "error_frame"
    ML_WINDOW_ANOMALY = "ml_window_anomaly"


class CanFrame(BaseModel):
    """Serializable snapshot of a raw CAN frame."""

    model_config = ConfigDict(frozen=True)

    timestamp: float = Field(description="Epoch seconds as reported by the bus driver.")
    arbitration_id: int = Field(ge=0, le=0x1FFFFFFF)
    is_extended_id: bool = False
    is_error_frame: bool = False
    is_remote_frame: bool = False
    dlc: int = Field(ge=0, le=64)
    data: str = Field(default="", description="Payload as lowercase hex, two chars per byte.")
    channel: str | None = None

    @field_validator("data")
    @classmethod
    def _validate_hex(cls, value: str) -> str:
        value = value.lower()
        if not _HEX_RE.fullmatch(value):
            raise ValueError("data must be an even-length hex string")
        return value


class AlertEvent(BaseModel):
    """A Fast-Path anomaly handed to the Slow Path / API.

    Carries a bounded context window (by default +/- 50 frames around the trigger),
    never an unbounded frame stream.
    """

    model_config = ConfigDict(frozen=True)

    alert_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    detected_at: float = Field(description="Bus timestamp (epoch s) when the anomaly was detected.")
    alert_type: AlertType
    severity: Severity
    can_id: int | None = Field(default=None, ge=0, le=0x1FFFFFFF)
    message: str
    details: dict[str, DetailValue] = Field(default_factory=dict)
    trigger_frame: CanFrame | None = None
    context_before: list[CanFrame] = Field(default_factory=list)
    context_after: list[CanFrame] = Field(default_factory=list)
    context_complete: bool = Field(
        default=True,
        description="False if the post-trigger window was cut short (timeout/back-pressure).",
    )
