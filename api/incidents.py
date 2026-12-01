"""In-memory incident store (bounded). Repeat alerts are merged to avoid one LLM run per frame burst."""

from __future__ import annotations

from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any

from api.schemas import AlertEvent, AlertType, IncidentRecord

MAX_RELATED_ALERTS = 50


class IncidentStore:
    """Single-threaded (API event loop only). Newest-first listing, oldest evicted beyond ``maxlen``."""

    def __init__(self, maxlen: int = 500, merge_window_s: float = 10.0) -> None:
        self._maxlen = maxlen
        self._merge_window_s = merge_window_s
        self._items: OrderedDict[str, IncidentRecord] = OrderedDict()
        self._latest_by_key: dict[tuple[AlertType, int | None], str] = {}

    def __len__(self) -> int:
        return len(self._items)

    def add_alert(self, alert: AlertEvent) -> tuple[IncidentRecord, bool]:
        """Create an incident, or merge into a recent one with the same (alert_type, can_id).

        Returns ``(incident, merged)``.
        """
        key = (alert.alert_type, alert.can_id)
        existing_id = self._latest_by_key.get(key)
        existing = self._items.get(existing_id) if existing_id else None
        if existing is not None and alert.detected_at - existing.last_alert_at <= self._merge_window_s:
            related = [*existing.related_alert_ids, alert.alert_id][-MAX_RELATED_ALERTS:]
            merged = self._replace(
                existing,
                occurrences=existing.occurrences + 1,
                last_alert_at=max(existing.last_alert_at, alert.detected_at),
                related_alert_ids=related,
            )
            return merged, True

        incident = IncidentRecord(alert=alert, last_alert_at=alert.detected_at)
        self._items[incident.incident_id] = incident
        self._latest_by_key[key] = incident.incident_id
        while len(self._items) > self._maxlen:
            old_id, old = self._items.popitem(last=False)
            old_key = (old.alert.alert_type, old.alert.can_id)
            if self._latest_by_key.get(old_key) == old_id:
                del self._latest_by_key[old_key]
        return incident, False

    def update(self, incident_id: str, **changes: Any) -> IncidentRecord | None:
        current = self._items.get(incident_id)
        return None if current is None else self._replace(current, **changes)

    def _replace(self, incident: IncidentRecord, **changes: Any) -> IncidentRecord:
        updated = incident.model_copy(update={**changes, "updated_at": datetime.now(UTC)})
        self._items[incident.incident_id] = updated
        return updated

    def get(self, incident_id: str) -> IncidentRecord | None:
        return self._items.get(incident_id)

    def recent(self, limit: int = 50) -> list[IncidentRecord]:
        out: list[IncidentRecord] = []
        for incident in reversed(self._items.values()):
            if len(out) >= limit:
                break
            out.append(incident)
        return out
