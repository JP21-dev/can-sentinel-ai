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
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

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


# --------------------------------------------------------------------------------------
# Slow Path (AI diagnostic agent)
# --------------------------------------------------------------------------------------


class Classification(StrEnum):
    SECURITY_INTRUSION = "SECURITY_INTRUSION"
    HARDWARE_BUS_FAULT = "HARDWARE_BUS_FAULT"
    INCONCLUSIVE = "INCONCLUSIVE"


class AttackVector(StrEnum):
    """Finer-grained attack type (``none`` for hardware faults)."""

    DOS = "dos"
    FUZZING = "fuzzing"
    SPOOFING = "spoofing"
    NONE = "none"
    UNKNOWN = "unknown"


class DiagnosticReport(BaseModel):
    """Strict JSON the LLM must produce (also used as the Ollama structured-output schema)."""

    model_config = ConfigDict(extra="ignore")

    classification: Classification = Field(
        description="SECURITY_INTRUSION, HARDWARE_BUS_FAULT or INCONCLUSIVE."
    )
    attack_vector: AttackVector = Field(
        description="dos, fuzzing or spoofing for intrusions; none for hardware faults; unknown otherwise."
    )
    severity: Severity = Field(description="low, medium, high or critical.")
    confidence: float = Field(ge=0.0, le=1.0, description="0.0-1.0 confidence in the classification.")
    root_cause: str = Field(
        min_length=1,
        description="Concise root-cause analysis citing concrete decoded evidence (IDs, signals, rates).",
    )
    recommended_action: str = Field(min_length=1, description="Concrete next steps for the engineer.")
    affected_ecus: list[str] = Field(
        default_factory=list, description="ECU names (e.g. ABS, BCM) or CAN IDs (e.g. 0x200)."
    )

    @field_validator("classification", "severity", "attack_vector", mode="before")
    @classmethod
    def _normalize_enum(cls, value: object, info: ValidationInfo) -> object:
        if not isinstance(value, str):
            return value
        value = value.strip()
        return value.upper() if info.field_name == "classification" else value.lower()

    @field_validator("confidence", mode="before")
    @classmethod
    def _percent_to_fraction(cls, value: object) -> object:
        if isinstance(value, int | float) and 1.0 < value <= 100.0:
            return value / 100.0
        return value

    @field_validator("affected_ecus", mode="before")
    @classmethod
    def _coerce_list(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value


class KnowledgeSource(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str = Field(description="Knowledge-base file name.")
    heading: str
    chunk_id: str
    score: float = Field(description="Cosine similarity (1.0 = identical).")


class Diagnosis(BaseModel):
    """Final Slow-Path output: the LLM report plus trigger metadata and provenance."""

    model_config = ConfigDict(frozen=True)

    diagnosis_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    alert_id: str
    alert_type: AlertType
    alert_severity: Severity
    alert_message: str
    can_id: int | None = None
    trigger_frame: CanFrame | None = None
    detected_at: float = Field(description="Bus timestamp (epoch s) of the triggering anomaly.")
    alert_created_at: datetime
    diagnosed_at: datetime
    latency_ms: float = Field(ge=0.0, description="Slow-Path wall time from graph start to report.")
    report: DiagnosticReport
    evidence_summary: str = Field(description="Decoded context summary that was given to the LLM.")
    sources: list[KnowledgeSource] = Field(default_factory=list)
    model: str
    fallback: bool = Field(default=False, description="True if the report is a non-LLM fallback.")
    errors: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------
# API: telemetry, incidents, simulation
# --------------------------------------------------------------------------------------


class BusStats(BaseModel):
    """Live bus telemetry sampled by the Fast Path (default every 250 ms)."""

    model_config = ConfigDict(frozen=True)

    timestamp: float = Field(description="Epoch seconds when the sample was taken.")
    fps: float = Field(ge=0.0, description="Frames per second over the last sample interval.")
    bus_load_pct: float = Field(ge=0.0, le=100.0, description="Estimated load vs. nominal bitrate.")
    active_ids: int = Field(ge=0, description="Distinct arbitration IDs seen in the last second.")
    active_ecus: int = Field(default=0, ge=0, description="DBC transmitters (ECUs) heard in the last second.")
    known_ecus: int = Field(default=0, ge=0, description="ECUs that transmit in the DBC.")
    total_frames: int = Field(default=0, ge=0)
    error_frames: int = Field(default=0, ge=0)
    learning: bool = Field(default=False, description="True while the IDS is learning its baseline.")
    mean_frame_us: float = Field(default=0.0, ge=0.0, description="Mean Fast-Path processing time.")
    max_frame_us: float = Field(default=0.0, ge=0.0)
    alerts_emitted: int = Field(default=0, ge=0)
    alerts_dropped: int = Field(default=0, ge=0)


class IncidentStatus(StrEnum):
    QUEUED = "queued"
    DIAGNOSING = "diagnosing"
    DIAGNOSED = "diagnosed"
    SKIPPED = "skipped"  # diagnosis queue full (back-pressure) - alert kept, no AI report


class IncidentRecord(BaseModel):
    """One Fast-Path alert (plus repeats merged into it) and its AI diagnosis."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    status: IncidentStatus = IncidentStatus.QUEUED
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    alert: AlertEvent
    occurrences: int = Field(default=1, ge=1, description="Alerts merged into this incident.")
    last_alert_at: float = Field(description="Bus timestamp of the most recent merged alert.")
    related_alert_ids: list[str] = Field(default_factory=list)
    diagnosis: Diagnosis | None = None
    notified: bool = Field(default=False, description="True once a Discord alert was delivered.")

    @property
    def report(self) -> DiagnosticReport | None:
        return self.diagnosis.report if self.diagnosis is not None else None

    def without_context(self) -> IncidentRecord:
        """Copy without the +/- 50 frame window (keeps list payloads small)."""
        alert = self.alert.model_copy(update={"context_before": [], "context_after": []})
        return self.model_copy(update={"alert": alert})


class BusStatsMessage(BaseModel):
    type: Literal["bus_stats"] = "bus_stats"
    data: BusStats


class AlertMessage(BaseModel):
    type: Literal["alert"] = "alert"
    incident_id: str
    merged: bool = Field(description="True if the alert was folded into an existing incident.")
    data: AlertEvent


class IncidentMessage(BaseModel):
    """Incident created or status changed (sent without the frame context)."""

    type: Literal["incident"] = "incident"
    data: IncidentRecord


class DiagnosisMessage(BaseModel):
    type: Literal["diagnosis"] = "diagnosis"
    incident_id: str
    data: Diagnosis


TelemetryMessage = Annotated[
    BusStatsMessage | AlertMessage | IncidentMessage | DiagnosisMessage, Field(discriminator="type")
]


class AttackType(StrEnum):
    DOS = "dos"
    FUZZ = "fuzz"
    SPOOF = "spoof"
    BUS_FAULT = "bus_fault"


class SimulationResponse(BaseModel):
    attack_type: AttackType
    duration_s: float
    interface: str
    channel: str
    started_at: datetime


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    fast_path_running: bool
    fast_path_error: str | None = None
    knowledge_base_ready: bool
    knowledge_base_error: str | None = None
    incidents: int
    diagnosis_queue: int
    websocket_clients: int
    simulation_running: str | None = None
