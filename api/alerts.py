"""Optional, best-effort Discord webhook alerts for completed diagnoses.

* No-op when ``DISCORD_WEBHOOK_URL`` is empty.
* Async ``httpx`` with a timeout; never raises into the caller.
* Colour-coded embed: red for ``SECURITY_INTRUSION``, amber for ``HARDWARE_BUS_FAULT``, grey otherwise.
* Only reports at or above ``ALERT_MIN_SEVERITY`` are sent.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from api.schemas import Classification, IncidentRecord, Severity

log = logging.getLogger("api.alerts")

COLOR_RED = 0xE53935
COLOR_AMBER = 0xFFB300
COLOR_GREY = 0x9E9E9E

CLASSIFICATION_COLORS: dict[Classification, int] = {
    Classification.SECURITY_INTRUSION: COLOR_RED,
    Classification.HARDWARE_BUS_FAULT: COLOR_AMBER,
    Classification.INCONCLUSIVE: COLOR_GREY,
}
SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}

# Discord embed limits.
_TITLE_MAX, _DESC_MAX, _FIELD_MAX = 256, 4096, 1024


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_embed_payload(incident: IncidentRecord) -> dict[str, Any]:
    """Pure function: incident with diagnosis -> Discord webhook JSON body."""
    diagnosis = incident.diagnosis
    if diagnosis is None:
        raise ValueError("incident has no diagnosis")
    report = diagnosis.report
    target = f"0x{diagnosis.can_id:03X}" if diagnosis.can_id is not None else "bus"
    label = report.classification.value.replace("_", " ")
    vector = (
        f" ({report.attack_vector.value})" if report.attack_vector.value not in ("none", "unknown") else ""
    )
    detected = datetime.fromtimestamp(diagnosis.detected_at, UTC).isoformat(timespec="milliseconds")
    fields = [
        {"name": "Severity", "value": report.severity.value.upper(), "inline": True},
        {"name": "Confidence", "value": f"{report.confidence:.0%}", "inline": True},
        {"name": "Target", "value": target, "inline": True},
        {
            "name": "Fast-Path alert",
            "value": _clip(f"{diagnosis.alert_type.value}: {diagnosis.alert_message}", _FIELD_MAX),
            "inline": False,
        },
        {
            "name": "Affected ECUs",
            "value": _clip(", ".join(report.affected_ecus) or "-", _FIELD_MAX),
            "inline": False,
        },
        {
            "name": "Recommended action",
            "value": _clip(report.recommended_action, _FIELD_MAX),
            "inline": False,
        },
        {"name": "Detected at (UTC)", "value": detected, "inline": True},
        {"name": "Occurrences", "value": str(incident.occurrences), "inline": True},
    ]
    if diagnosis.fallback:
        fields.append({"name": "Note", "value": "AI triage unavailable - fallback report", "inline": False})
    return {
        "username": "CAN Sentinel",
        "embeds": [
            {
                "title": _clip(f"{label}{vector} on {target}", _TITLE_MAX),
                "description": _clip(report.root_cause, _DESC_MAX),
                "color": CLASSIFICATION_COLORS[report.classification],
                "fields": fields,
                "footer": {
                    "text": f"can-sentinel-ai | incident {incident.incident_id[:8]} | {diagnosis.model}"
                },
                "timestamp": diagnosis.diagnosed_at.isoformat(),
            }
        ],
        "allowed_mentions": {"parse": []},
    }


class DiscordNotifier:
    def __init__(
        self,
        webhook_url: str,
        *,
        min_severity: Severity = Severity.HIGH,
        timeout_s: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._url = webhook_url.strip()
        self._min_rank = SEVERITY_RANK[min_severity]
        self._timeout = timeout_s
        self._client = client
        self._owns_client = client is None
        self.sent = 0
        self.failed = 0

    @property
    def enabled(self) -> bool:
        return bool(self._url)

    def should_notify(self, incident: IncidentRecord) -> bool:
        report = incident.report
        return self.enabled and report is not None and SEVERITY_RANK[report.severity] >= self._min_rank

    async def notify(self, incident: IncidentRecord) -> bool:
        """Post the embed. Returns True on success; never raises."""
        if not self.should_notify(incident):
            return False
        try:
            payload = build_embed_payload(incident)
            if self._client is None:
                self._client = httpx.AsyncClient(timeout=self._timeout)
            resp = await self._client.post(self._url, json=payload, timeout=self._timeout)
            if resp.status_code >= 400:
                self.failed += 1
                log.warning("Discord webhook returned HTTP %d", resp.status_code)
                return False
        except Exception as exc:  # noqa: BLE001 - alerts are best-effort by contract
            self.failed += 1
            # Never log the URL: it embeds the webhook secret.
            log.warning("Discord webhook failed: %s", type(exc).__name__)
            return False
        self.sent += 1
        return True

    async def aclose(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None
