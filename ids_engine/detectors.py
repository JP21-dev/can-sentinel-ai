"""Deterministic Fast-Path detectors (no LLM, no I/O, no awaits).

``FastPathIDS`` learns a baseline for ``baseline_seconds`` (default 5 s, measured on bus
timestamps from the first frame) and then runs these checks in real time:

(a) ``UnknownIdDetector``    - arbitration IDs not in the DBC / baseline allow-list.
(b) ``IdRateDetector``       - per-ID frequency spikes (> ``rate_spike_factor`` x baseline).
    ``BusRateDetector``      - whole-bus frequency spikes (catches floods of any ID).
(c) ``PayloadDetector``      - DLC mismatches, out-of-range values, impossible signal deltas
                               and broken alive/heartbeat counters.
(d) ``HeartbeatDetector``    - periodic messages missing for > ``heartbeat_timeout_factor``
                               x their period (time-driven, via ``check_timeouts``).
    ``ErrorFrameDetector``   - CAN error frames (physical / electrical layer symptoms).

Plus ``WindowAnomalyModel``: an IsolationForest over per-window feature vectors. It is fit
and scored only from the housekeeping tick (never per frame), keeping the frame path O(1).

Every per-frame detector shares one interface (:class:`Detector`): ``learn`` during the
baseline phase, ``finalize`` once with the learned :class:`Baseline`, then ``check`` per frame.
"""

from __future__ import annotations

import math
import re
import statistics
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import can
import cantools
import numpy as np
from cantools.database.can import Database
from cantools.database.can import Message as DbcMessage

# Imported eagerly on purpose: a lazy first import inside fit() takes ~0.8 s holding the GIL, which
# would freeze the Fast-Path thread right when the baseline phase ends.
from sklearn.ensemble import IsolationForest

from api.schemas import AlertType, DetailValue, Severity

if TYPE_CHECKING:
    from ids_engine.config import IDSSettings

COUNTER_NAME_RE = re.compile(r"counter|heartbeat|alive", re.IGNORECASE)

# Linux SocketCAN error classes (include/uapi/linux/can/error.h).
ERROR_CLASSES: dict[int, str] = {
    0x001: "tx_timeout",
    0x002: "lost_arbitration",
    0x004: "controller",
    0x008: "protocol_violation",
    0x010: "transceiver",
    0x020: "no_ack",
    0x040: "bus_off",
    0x080: "bus_error",
    0x100: "controller_restarted",
    0x200: "error_counter",
}
PROT_TYPES: dict[int, str] = {
    0x01: "bit",
    0x02: "form",
    0x04: "stuff",
    0x08: "bit0",
    0x10: "bit1",
    0x20: "overload",
    0x40: "active_error",
    0x80: "tx",
}


# --------------------------------------------------------------------------------------
# Config, baseline, detection records
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    baseline_seconds: float = 5.0
    rate_spike_factor: float = 2.5
    heartbeat_timeout_factor: float = 3.0
    cooldown_s: float = 1.0
    min_rate_window_s: float = 0.5
    rate_window_periods: int = 10
    bus_window_s: float = 0.25
    min_bus_window_frames: int = 10
    delta_margin: float = 4.0
    delta_range_floor: float = 0.01
    min_baseline_samples: int = 5
    max_tracked_ids: int = 2048
    window_s: float = 0.1
    isoforest_enabled: bool = True
    isoforest_contamination: float = 0.01
    isoforest_random_state: int = 42
    isoforest_consecutive: int = 3
    isoforest_envelope_z: float = 8.0
    isoforest_min_train: int = 20

    @classmethod
    def from_settings(cls, s: IDSSettings) -> DetectorConfig:
        return cls(
            baseline_seconds=s.ids_baseline_seconds,
            rate_spike_factor=s.ids_rate_spike_factor,
            heartbeat_timeout_factor=s.ids_heartbeat_timeout_factor,
            cooldown_s=s.ids_alert_cooldown_s,
            window_s=s.ids_window_ms / 1000.0,
            isoforest_enabled=s.ids_isoforest_enabled,
            isoforest_contamination=s.ids_isoforest_contamination,
            isoforest_random_state=s.ids_isoforest_random_state,
        )


@dataclass(slots=True)
class Detection:
    """Lightweight internal detection; converted to a Pydantic ``AlertEvent`` by the listener."""

    alert_type: AlertType
    severity: Severity
    message: str
    timestamp: float
    can_id: int | None = None
    details: dict[str, DetailValue] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Baseline:
    """What the IDS learned about normal traffic."""

    duration_s: float
    bus_rate_hz: float
    known_ids: frozenset[int]
    periods_s: dict[int, float]
    expected_dlc: dict[int, int]
    sample_counts: dict[int, int]


@dataclass(slots=True)
class _IdLearnStats:
    count: int = 0
    last_ts: float | None = None
    intervals: deque[float] = field(default_factory=lambda: deque(maxlen=512))
    dlcs: set[int] = field(default_factory=set)


class _BaselineLearner:
    def __init__(self, config: DetectorConfig) -> None:
        self._config = config
        self._stats: dict[int, _IdLearnStats] = {}
        self.first_ts: float | None = None
        self.last_ts: float | None = None
        self.frames = 0

    def observe(self, frame: can.Message, ts: float) -> None:
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts
        self.frames += 1
        st = self._stats.get(frame.arbitration_id)
        if st is None:
            if len(self._stats) >= self._config.max_tracked_ids:
                return
            st = self._stats[frame.arbitration_id] = _IdLearnStats()
        if st.last_ts is not None:
            st.intervals.append(ts - st.last_ts)
        st.last_ts = ts
        st.count += 1
        st.dlcs.add(frame.dlc)

    def build(self, db: Database | None, end_ts: float) -> Baseline:
        cfg = self._config
        start = self.first_ts if self.first_ts is not None else end_ts
        duration = max(end_ts - start, 1e-3)
        dbc_ids = {m.frame_id: m for m in db.messages} if db is not None else {}

        known: set[int] = set(dbc_ids)
        periods: dict[int, float] = {}
        expected_dlc: dict[int, int] = {}
        counts: dict[int, int] = {}
        for can_id, st in self._stats.items():
            counts[can_id] = st.count
            if st.count >= cfg.min_baseline_samples:
                known.add(can_id)
                if st.intervals:
                    periods[can_id] = statistics.median(st.intervals)
                if can_id not in dbc_ids and len(st.dlcs) == 1:
                    expected_dlc[can_id] = next(iter(st.dlcs))
        for can_id, msg_def in dbc_ids.items():
            expected_dlc[can_id] = msg_def.length
            if can_id not in periods and msg_def.cycle_time:
                periods[can_id] = msg_def.cycle_time / 1000.0
        return Baseline(
            duration_s=duration,
            bus_rate_hz=self.frames / duration,
            known_ids=frozenset(known),
            periods_s=periods,
            expected_dlc=expected_dlc,
            sample_counts=counts,
        )


# --------------------------------------------------------------------------------------
# Detector interface + implementations
# --------------------------------------------------------------------------------------


class Detector:
    """Common interface for per-frame detectors. All methods must be fast and non-blocking."""

    name: str = "detector"

    def learn(self, frame: can.Message, ts: float) -> None:
        """Called for each non-error frame during the baseline phase."""

    def finalize(self, baseline: Baseline) -> None:
        """Called once when the baseline phase ends."""

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        """Called for each non-error frame after the baseline phase."""
        return None


class UnknownIdDetector(Detector):
    name = "unknown_id"

    def __init__(self) -> None:
        self._known: frozenset[int] = frozenset()

    def finalize(self, baseline: Baseline) -> None:
        self._known = baseline.known_ids

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        can_id = frame.arbitration_id
        if can_id in self._known:
            return None
        return Detection(
            alert_type=AlertType.UNKNOWN_ID,
            severity=Severity.MEDIUM,
            message=f"Unknown arbitration ID 0x{can_id:03X} (not in DBC or baseline)",
            timestamp=ts,
            can_id=can_id,
            details={
                "dlc": frame.dlc,
                "data": bytes(frame.data).hex(),
                "is_extended_id": frame.is_extended_id,
            },
        )


@dataclass(slots=True)
class _RateTrack:
    period_s: float
    window_s: float
    max_count: int
    times: deque[float] = field(default_factory=deque)


class IdRateDetector(Detector):
    """Sliding-window frame count per known periodic ID (amortized O(1) per frame)."""

    name = "id_rate"

    def __init__(self, config: DetectorConfig) -> None:
        self._config = config
        self._tracks: dict[int, _RateTrack] = {}

    def finalize(self, baseline: Baseline) -> None:
        cfg = self._config
        for can_id, period in baseline.periods_s.items():
            if period <= 0:
                continue
            window = max(cfg.min_rate_window_s, cfg.rate_window_periods * period)
            max_count = math.ceil(cfg.rate_spike_factor * window / period)
            self._tracks[can_id] = _RateTrack(period, window, max_count)

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        track = self._tracks.get(frame.arbitration_id)
        if track is None:
            return None
        times = track.times
        times.append(ts)
        cutoff = ts - track.window_s
        while times and times[0] <= cutoff:
            times.popleft()
        n = len(times)
        if n <= track.max_count:
            return None
        observed_hz = n / track.window_s
        baseline_hz = 1.0 / track.period_s
        mean_ia_ms = (times[-1] - times[0]) / (n - 1) * 1000.0 if n > 1 else 0.0
        return Detection(
            alert_type=AlertType.RATE_SPIKE,
            severity=Severity.HIGH,
            message=(
                f"0x{frame.arbitration_id:03X} rate {observed_hz:.0f} Hz is "
                f"{observed_hz / baseline_hz:.1f}x baseline ({baseline_hz:.0f} Hz)"
            ),
            timestamp=ts,
            can_id=frame.arbitration_id,
            details={
                "scope": "id",
                "observed_hz": round(observed_hz, 2),
                "baseline_hz": round(baseline_hz, 2),
                "ratio": round(observed_hz / baseline_hz, 2),
                "window_s": track.window_s,
                "frames_in_window": n,
                "mean_interarrival_ms": round(mean_ia_ms, 3),
                "baseline_interarrival_ms": round(track.period_s * 1000.0, 3),
            },
        )


class BusRateDetector(Detector):
    """Whole-bus frame rate vs baseline; catches floods on any (including unknown) ID."""

    name = "bus_rate"

    def __init__(self, config: DetectorConfig) -> None:
        self._config = config
        self._times: deque[float] = deque()
        self._max_count = 0
        self._baseline_hz = 0.0
        self._id_counts: dict[int, int] = {}

    def finalize(self, baseline: Baseline) -> None:
        cfg = self._config
        self._baseline_hz = baseline.bus_rate_hz
        self._max_count = max(
            cfg.min_bus_window_frames,
            math.ceil(cfg.rate_spike_factor * baseline.bus_rate_hz * cfg.bus_window_s),
        )

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        times = self._times
        times.append(ts)
        cutoff = ts - self._config.bus_window_s
        while times and times[0] <= cutoff:
            times.popleft()
        n = len(times)
        if n <= self._max_count:
            return None
        observed_hz = n / self._config.bus_window_s
        ratio = observed_hz / self._baseline_hz if self._baseline_hz else float("inf")
        return Detection(
            alert_type=AlertType.RATE_SPIKE,
            severity=Severity.HIGH,
            message=f"Bus load {observed_hz:.0f} fps is {ratio:.1f}x baseline ({self._baseline_hz:.0f} fps)",
            timestamp=ts,
            can_id=None,
            details={
                "scope": "bus",
                "observed_hz": round(observed_hz, 2),
                "baseline_hz": round(self._baseline_hz, 2),
                "ratio": round(ratio, 2),
                "window_s": self._config.bus_window_s,
                "frames_in_window": n,
                "trigger_id": frame.arbitration_id,
            },
        )


@dataclass(frozen=True, slots=True)
class _SignalSpec:
    name: str
    minimum: float | None
    maximum: float | None
    scale: float
    counter_modulus: int | None


class PayloadDetector(Detector):
    """DLC mismatches, out-of-range values, impossible deltas and broken counters."""

    name = "payload"

    def __init__(self, config: DetectorConfig, db: Database | None) -> None:
        self._config = config
        self._defs: dict[int, DbcMessage] = {m.frame_id: m for m in db.messages} if db else {}
        self._specs: dict[int, tuple[_SignalSpec, ...]] = {
            can_id: tuple(self._spec(s) for s in m.signals) for can_id, m in self._defs.items()
        }
        self._expected_dlc: dict[int, int] = {k: m.length for k, m in self._defs.items()}
        self._last: dict[int, dict[str, float]] = {}
        self._max_delta: dict[int, dict[str, float]] = {}
        self._samples: dict[int, int] = {}
        self._limits: dict[int, dict[str, float]] = {}

    @staticmethod
    def _spec(sig: object) -> _SignalSpec:
        name: str = sig.name  # type: ignore[attr-defined]
        scale = float(sig.scale)  # type: ignore[attr-defined]
        is_counter = (
            COUNTER_NAME_RE.search(name) is not None
            and scale == 1
            and float(sig.offset) == 0  # type: ignore[attr-defined]
            and not sig.is_signed  # type: ignore[attr-defined]
        )
        return _SignalSpec(
            name=name,
            minimum=None if sig.minimum is None else float(sig.minimum),  # type: ignore[attr-defined]
            maximum=None if sig.maximum is None else float(sig.maximum),  # type: ignore[attr-defined]
            scale=scale,
            counter_modulus=(1 << int(sig.length)) if is_counter else None,  # type: ignore[attr-defined]
        )

    def _decode(self, frame: can.Message) -> dict[str, float] | None:
        msg_def = self._defs.get(frame.arbitration_id)
        if msg_def is None or frame.is_remote_frame or frame.dlc != msg_def.length:
            return None
        try:
            decoded = msg_def.decode(bytes(frame.data), decode_choices=False, scaling=True)
        except Exception:  # noqa: BLE001 - malformed payloads must never crash the hot path
            return None
        assert isinstance(decoded, dict)
        return {k: float(v) for k, v in decoded.items()}  # type: ignore[arg-type]

    def learn(self, frame: can.Message, ts: float) -> None:
        values = self._decode(frame)
        if values is None:
            return
        can_id = frame.arbitration_id
        self._samples[can_id] = self._samples.get(can_id, 0) + 1
        prev = self._last.get(can_id)
        if prev is not None:
            max_delta = self._max_delta.setdefault(can_id, {})
            for spec in self._specs[can_id]:
                if spec.counter_modulus is None:
                    d = abs(values[spec.name] - prev[spec.name])
                    if d > max_delta.get(spec.name, 0.0):
                        max_delta[spec.name] = d
        self._last[can_id] = values

    def finalize(self, baseline: Baseline) -> None:
        cfg = self._config
        for can_id, dlc in baseline.expected_dlc.items():
            self._expected_dlc.setdefault(can_id, dlc)
        for can_id, specs in self._specs.items():
            if self._samples.get(can_id, 0) < cfg.min_baseline_samples:
                continue  # not enough evidence for delta limits; range/counter checks still apply
            learned = self._max_delta.get(can_id, {})
            limits: dict[str, float] = {}
            for spec in specs:
                if spec.counter_modulus is not None:
                    continue
                span = (
                    spec.maximum - spec.minimum
                    if spec.maximum is not None and spec.minimum is not None
                    else 0.0
                )
                limits[spec.name] = max(
                    cfg.delta_margin * learned.get(spec.name, 0.0),
                    cfg.delta_range_floor * span,
                    2.0 * spec.scale,
                )
            self._limits[can_id] = limits

    def reset_continuity(self, can_id: int) -> None:
        """Forget the last values (e.g. after a heartbeat gap) so the next frame isn't a 'jump'."""
        self._last.pop(can_id, None)

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        can_id = frame.arbitration_id
        expected = self._expected_dlc.get(can_id)
        if expected is not None and frame.dlc != expected:
            return Detection(
                alert_type=AlertType.DLC_MISMATCH,
                severity=Severity.MEDIUM,
                message=f"0x{can_id:03X} DLC {frame.dlc} != expected {expected}",
                timestamp=ts,
                can_id=can_id,
                details={"dlc": frame.dlc, "expected_dlc": expected, "data": bytes(frame.data).hex()},
            )
        values = self._decode(frame)
        if values is None:
            return None
        prev = self._last.get(can_id)
        self._last[can_id] = values
        limits = self._limits.get(can_id)
        violations: list[str] = []
        details: dict[str, DetailValue] = {}
        for spec in self._specs[can_id]:
            v = values[spec.name]
            tol = spec.scale / 2.0
            if (spec.minimum is not None and v < spec.minimum - tol) or (
                spec.maximum is not None and v > spec.maximum + tol
            ):
                violations.append(f"{spec.name}:out_of_range")
            if prev is None:
                continue
            p = prev[spec.name]
            if spec.counter_modulus is not None:
                if int(v) != (int(p) + 1) % spec.counter_modulus:
                    violations.append(f"{spec.name}:counter_jump")
                    details[f"{spec.name}_expected"] = (int(p) + 1) % spec.counter_modulus
            elif limits is not None and spec.name in limits and abs(v - p) > limits[spec.name]:
                violations.append(f"{spec.name}:impossible_delta")
                details[f"{spec.name}_delta_limit"] = round(limits[spec.name], 4)
            if violations and violations[-1].startswith(spec.name + ":"):
                details[spec.name] = v
                details[f"{spec.name}_prev"] = p
        if not violations:
            return None
        for spec in self._specs[can_id]:  # include out-of-range values without a prev frame
            details.setdefault(spec.name, values[spec.name])
        details["violations"] = violations
        return Detection(
            alert_type=AlertType.IMPOSSIBLE_SIGNAL,
            severity=Severity.HIGH,
            message=f"0x{can_id:03X} impossible signal change: {', '.join(violations)}",
            timestamp=ts,
            can_id=can_id,
            details=details,
        )


class HeartbeatDetector(Detector):
    """Tracks last-seen time of every periodic ID; timeouts are evaluated by ``check_time``."""

    name = "heartbeat"

    def __init__(self, config: DetectorConfig) -> None:
        self._config = config
        self._timeouts: dict[int, float] = {}
        self._last_seen: dict[int, float] = {}
        self._missing: set[int] = set()

    def learn(self, frame: can.Message, ts: float) -> None:
        if frame.arbitration_id in self._last_seen or len(self._last_seen) < self._config.max_tracked_ids:
            self._last_seen[frame.arbitration_id] = ts

    def finalize(self, baseline: Baseline) -> None:
        f = self._config.heartbeat_timeout_factor
        self._timeouts = {k: f * p for k, p in baseline.periods_s.items() if p > 0}
        self._last_seen = {k: v for k, v in self._last_seen.items() if k in self._timeouts}

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        can_id = frame.arbitration_id
        if can_id in self._timeouts:
            self._last_seen[can_id] = ts
            self._missing.discard(can_id)
        return None

    @property
    def missing_ids(self) -> frozenset[int]:
        return frozenset(self._missing)

    def check_time(self, now: float) -> list[Detection]:
        out: list[Detection] = []
        for can_id, timeout in self._timeouts.items():
            last = self._last_seen.get(can_id)
            if last is None or can_id in self._missing:
                continue
            silent = now - last
            if silent > timeout:
                self._missing.add(can_id)
                period = timeout / self._config.heartbeat_timeout_factor
                out.append(
                    Detection(
                        alert_type=AlertType.MISSING_PERIODIC,
                        severity=Severity.HIGH,
                        message=(
                            f"0x{can_id:03X} silent for {silent * 1000:.0f} ms "
                            f"(period {period * 1000:.0f} ms)"
                        ),
                        timestamp=now,
                        can_id=can_id,
                        details={
                            "silent_ms": round(silent * 1000.0, 1),
                            "period_ms": round(period * 1000.0, 1),
                            "timeout_ms": round(timeout * 1000.0, 1),
                            "last_seen": last,
                        },
                    )
                )
        return out


class ErrorFrameDetector(Detector):
    name = "error_frame"

    def check(self, frame: can.Message, ts: float) -> Detection | None:
        if not frame.is_error_frame:
            return None
        err = frame.arbitration_id
        classes = [name for bit, name in ERROR_CLASSES.items() if err & bit]
        data = bytes(frame.data)
        details: dict[str, DetailValue] = {"error_class": classes, "data": data.hex()}
        if len(data) >= 3 and err & 0x008:
            details["protocol_error"] = [n for bit, n in PROT_TYPES.items() if data[2] & bit]
        if len(data) >= 8:
            details["tx_error_counter"] = data[6]
            details["rx_error_counter"] = data[7]
        return Detection(
            alert_type=AlertType.ERROR_FRAME,
            severity=Severity.HIGH,
            message=f"CAN error frame: {', '.join(classes) or 'unspecified'}",
            timestamp=ts,
            can_id=None,
            details=details,
        )


# --------------------------------------------------------------------------------------
# IsolationForest over per-window features
# --------------------------------------------------------------------------------------


@dataclass(slots=True)
class WindowStats:
    start: float
    end: float
    total: int
    errors: int
    dlc_sum: int
    counts: dict[int, int]


class WindowAnomalyModel:
    """Windowed features -> IsolationForest. ``observe`` is O(1); fit/score run off the frame path.

    Features are robustly standardized against the baseline (median / IQR with per-feature
    floors). IsolationForest cannot extrapolate along features that were constant in training
    (e.g. unknown-ID rate = 0), so a window is anomalous if the forest flags it *or* any
    standardized feature leaves the baseline envelope (``|z| > isoforest_envelope_z``).
    """

    FEATURE_NAMES: tuple[str, ...] = ("bus_fps", "unknown_fps", "error_fps", "mean_dlc", "distinct_ids")
    _FLOORS: tuple[float, ...] = (10.0, 10.0, 2.0, 0.5, 1.0)
    _ID_FPS_FLOOR = 10.0

    def __init__(self, config: DetectorConfig) -> None:
        self._config = config
        self._start: float | None = None
        self._reset_counters()
        self._train: list[WindowStats] = []
        self._known: tuple[int, ...] = ()
        self._model: IsolationForest | None = None
        self._center: np.ndarray | None = None
        self._scale: np.ndarray | None = None
        self._streak = 0

    def _reset_counters(self) -> None:
        self._total = 0
        self._errors = 0
        self._dlc_sum = 0
        self._counts: dict[int, int] = {}

    @property
    def fitted(self) -> bool:
        return self._model is not None

    def observe(self, frame: can.Message) -> None:
        if frame.is_error_frame:
            self._errors += 1
            return
        self._total += 1
        self._dlc_sum += frame.dlc
        self._counts[frame.arbitration_id] = self._counts.get(frame.arbitration_id, 0) + 1

    def roll(self, now: float) -> WindowStats | None:
        if self._start is None:
            self._start = now
            self._reset_counters()
            return None
        if now - self._start < self._config.window_s:
            return None
        stats = WindowStats(self._start, now, self._total, self._errors, self._dlc_sum, self._counts)
        self._start = now
        self._reset_counters()
        return stats

    def add_training(self, stats: WindowStats) -> None:
        self._train.append(stats)

    def vectorize(self, stats: WindowStats) -> np.ndarray:
        dur = max(stats.end - stats.start, 1e-6)
        known_total = sum(stats.counts.get(k, 0) for k in self._known)
        vec = [
            stats.total / dur,
            (stats.total - known_total) / dur,
            stats.errors / dur,
            stats.dlc_sum / stats.total if stats.total else 0.0,
            float(len(stats.counts)),
        ]
        vec.extend(stats.counts.get(k, 0) / dur for k in self._known)
        return np.asarray(vec, dtype=np.float64)

    def _feature_name(self, idx: int) -> str:
        if idx < len(self.FEATURE_NAMES):
            return self.FEATURE_NAMES[idx]
        return f"id_0x{self._known[idx - len(self.FEATURE_NAMES)]:03X}_fps"

    def fit(self, known_ids: frozenset[int]) -> bool:
        """Heavy (~10-100 ms): call via ``asyncio.to_thread``, never on the frame path."""
        self._known = tuple(sorted(known_ids))
        if len(self._train) < self._config.isoforest_min_train:
            self._train.clear()
            return False
        X = np.vstack([self.vectorize(s) for s in self._train])
        floors = np.asarray(self._FLOORS + (self._ID_FPS_FLOOR,) * len(self._known))
        q25, q50, q75 = np.percentile(X, [25, 50, 75], axis=0)
        self._center = q50
        self._scale = np.maximum((q75 - q25) / 1.349, floors)
        X = (X - self._center) / self._scale
        model = IsolationForest(
            n_estimators=100,
            contamination=self._config.isoforest_contamination,
            random_state=self._config.isoforest_random_state,
        )
        model.fit(X)
        self._model = model
        self._train.clear()
        return True

    def score(self, stats: WindowStats) -> Detection | None:
        if self._model is None or self._center is None or self._scale is None:
            return None
        vec = self.vectorize(stats)
        z = (vec - self._center) / self._scale
        score = float(self._model.decision_function(z.reshape(1, -1))[0])
        top = int(np.argmax(np.abs(z)))
        out_of_envelope = bool(abs(z[top]) > self._config.isoforest_envelope_z)
        if score >= 0 and not out_of_envelope:
            self._streak = 0
            return None
        self._streak += 1
        if self._streak < self._config.isoforest_consecutive:
            return None
        return Detection(
            alert_type=AlertType.ML_WINDOW_ANOMALY,
            severity=Severity.LOW,
            message=f"IsolationForest: {self._streak} consecutive anomalous traffic windows",
            timestamp=stats.end,
            details={
                "anomaly_score": round(score, 4),
                "isolation_forest_flag": score < 0,
                "out_of_envelope": out_of_envelope,
                "top_feature": self._feature_name(top),
                "top_feature_z": round(float(z[top]), 2),
                "consecutive_windows": self._streak,
                "window_fps": round(float(vec[0]), 1),
                "unknown_fps": round(float(vec[1]), 1),
                "error_fps": round(float(vec[2]), 1),
                "distinct_ids": int(vec[4]),
            },
        )


# --------------------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------------------

_GLOBAL_COOLDOWN = frozenset({AlertType.UNKNOWN_ID, AlertType.ERROR_FRAME, AlertType.ML_WINDOW_ANOMALY})


class FastPathIDS:
    """Runs the baseline phase, then all detectors, with per-key alert cooldown/coalescing.

    ``process(frame)`` is the hot path: O(1) amortized, no I/O, no awaits.
    ``check_timeouts(now)`` / ``roll_window(now)`` are housekeeping driven by a timer.
    """

    def __init__(self, db: Database | None, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self.db = db
        self._learner = _BaselineLearner(self.config)
        self.unknown = UnknownIdDetector()
        self.id_rate = IdRateDetector(self.config)
        self.bus_rate = BusRateDetector(self.config)
        self.payload = PayloadDetector(self.config, db)
        self.heartbeat = HeartbeatDetector(self.config)
        self.error = ErrorFrameDetector()
        self.detectors: tuple[Detector, ...] = (
            self.heartbeat,
            self.unknown,
            self.bus_rate,
            self.id_rate,
            self.payload,
        )
        self.window = WindowAnomalyModel(self.config)
        self.baseline: Baseline | None = None
        self._learn_until: float | None = None
        self._last_emit: dict[tuple[AlertType, int | None], float] = {}
        self._suppressed: dict[tuple[AlertType, int | None], int] = {}
        self._fit_attempted = False

    # -- state -------------------------------------------------------------------------

    @property
    def learning(self) -> bool:
        return self.baseline is None

    @property
    def ml_needs_fit(self) -> bool:
        return (
            self.config.isoforest_enabled
            and self.baseline is not None
            and not self.window.fitted
            and not self._fit_attempted
        )

    def finalize_baseline(self, end_ts: float) -> Baseline:
        baseline = self._learner.build(self.db, end_ts)
        for det in (*self.detectors, self.error):
            det.finalize(baseline)
        self.baseline = baseline
        return baseline

    # -- hot path ----------------------------------------------------------------------

    def process(self, frame: can.Message) -> list[Detection]:
        ts = frame.timestamp
        self.window.observe(frame)
        if self.baseline is None:
            if self._learn_until is None:
                self._learn_until = ts + self.config.baseline_seconds
            if ts < self._learn_until:
                if not frame.is_error_frame:
                    self._learner.observe(frame, ts)
                    for det in self.detectors:
                        det.learn(frame, ts)
                return []
            self.finalize_baseline(ts)

        if frame.is_error_frame:
            raw = self.error.check(frame, ts)
            admitted = self.admit(raw) if raw is not None else None
            return [admitted] if admitted is not None else []

        out: list[Detection] = []
        for detector in self.detectors:
            raw = detector.check(frame, ts)
            if raw is not None:
                admitted = self.admit(raw)
                if admitted is not None:
                    out.append(admitted)
        return out

    def admit(self, det: Detection) -> Detection | None:
        """Cooldown gate: at most one alert per key per ``cooldown_s``; counts what it suppresses."""
        key = (det.alert_type, None if det.alert_type in _GLOBAL_COOLDOWN else det.can_id)
        if det.alert_type is AlertType.RATE_SPIKE and det.details.get("scope") == "bus":
            key = (det.alert_type, -1)
        last = self._last_emit.get(key)
        if last is not None and det.timestamp - last < self.config.cooldown_s:
            self._suppressed[key] = self._suppressed.get(key, 0) + 1
            return None
        self._last_emit[key] = det.timestamp
        det.details["suppressed_since_last"] = self._suppressed.pop(key, 0)
        return det

    # -- housekeeping (timer-driven, off the frame path) -------------------------------

    def check_timeouts(self, now: float) -> list[Detection]:
        if self.baseline is None:
            if self._learn_until is None or now < self._learn_until:
                return []
            self.finalize_baseline(now)
        out: list[Detection] = []
        for det in self.heartbeat.check_time(now):
            if det.can_id is not None:
                self.payload.reset_continuity(det.can_id)
            admitted = self.admit(det)
            if admitted is not None:
                out.append(admitted)
        return out

    def roll_window(self, now: float) -> WindowStats | None:
        """Close the current feature window. Training windows are consumed internally."""
        stats = self.window.roll(now)
        if stats is None or not self.config.isoforest_enabled:
            return None
        if self.baseline is None:
            if self._learn_until is not None:  # only windows once traffic has started
                self.window.add_training(stats)
            return None
        return stats if self.window.fitted else None

    def fit_window_model(self) -> bool:
        """Heavy; run in a worker thread."""
        self._fit_attempted = True
        if self.baseline is None:
            return False
        return self.window.fit(self.baseline.known_ids)

    def score_window(self, stats: WindowStats) -> Detection | None:
        """Moderate cost; may run in a worker thread. Not cooldown-gated (call ``admit``)."""
        return self.window.score(stats)

    def tick(self, now: float) -> list[Detection]:
        """Synchronous convenience combining all housekeeping (used by tests / simple loops)."""
        out = self.check_timeouts(now)
        stats = self.roll_window(now)
        if self.ml_needs_fit:
            self.fit_window_model()
        if stats is not None:
            det = self.score_window(stats)
            if det is not None and (admitted := self.admit(det)) is not None:
                out.append(admitted)
        return out


def load_database(path: str | Path) -> Database:
    db = cantools.database.load_file(str(path))
    if not isinstance(db, Database):
        raise TypeError(f"{path} is not a CAN (DBC) database")
    return db


def build_ids(settings: IDSSettings) -> FastPathIDS:
    return FastPathIDS(load_database(settings.dbc_path), DetectorConfig.from_settings(settings))
