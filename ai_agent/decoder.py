"""Decode an ``AlertEvent``'s +/- 50 frame context window into readable evidence for the LLM.

Pure, deterministic and cheap. The output is both structured (``DecodedContext``) and rendered as a
compact, bounded text block (``DecodedContext.to_prompt_text``) that the triage prompt embeds.
"""

from __future__ import annotations

import itertools
import statistics
from collections import defaultdict

from cantools.database.can import Database
from cantools.database.can import Message as DbcMessage
from pydantic import BaseModel, ConfigDict, Field

from api.schemas import AlertEvent, CanFrame
from ids_engine.detectors import COUNTER_NAME_RE, ERROR_CLASSES, PROT_TYPES

MAX_PROMPT_CHARS = 6000


class SignalStats(BaseModel):
    unit: str = ""
    first: float
    last: float
    minimum: float
    maximum: float
    max_step: float = Field(description="Largest absolute change between consecutive frames.")


class CounterStats(BaseModel):
    signal: str
    modulus: int
    in_sequence: int = 0
    duplicates: int = 0
    regressions: int = 0
    gaps: int = 0


class IdSummary(BaseModel):
    can_id: int
    name: str | None = None
    sender: str | None = None
    count: int
    dlcs: list[int]
    dlc_mismatches: int = 0
    expected_period_ms: float | None = None
    mean_interval_ms: float | None = None
    jitter_ms: float | None = Field(default=None, description="Std-dev of inter-arrival times.")
    min_interval_ms: float | None = None
    rate_ratio: float | None = Field(default=None, description="Expected period / mean interval.")
    silent_at_end_ms: float | None = Field(
        default=None, description="Time from this ID's last frame to the end of the window."
    )
    signals: dict[str, SignalStats] = Field(default_factory=dict)
    counters: list[CounterStats] = Field(default_factory=list)
    undecodable: int = 0


class ErrorFrameSummary(BaseModel):
    count: int = 0
    classes: dict[str, int] = Field(default_factory=dict)
    protocol_errors: dict[str, int] = Field(default_factory=dict)
    max_tx_error_counter: int | None = None
    max_rx_error_counter: int | None = None


class DecodedContext(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_frames: int
    frames_before: int
    frames_after: int
    context_complete: bool
    window_s: float
    bus_fps: float
    ids: list[IdSummary]
    unknown_ids: list[int]
    error_frames: ErrorFrameSummary
    trigger_signals: dict[str, float] = Field(default_factory=dict)
    trigger_previous_signals: dict[str, float] = Field(default_factory=dict)
    affected_ecus: list[str] = Field(default_factory=list)

    def to_prompt_text(self, alert: AlertEvent) -> str:
        lines: list[str] = []
        target = f"0x{alert.can_id:03X}" if alert.can_id is not None else "bus"
        lines.append(f"ALERT: {alert.alert_type.value} | severity={alert.severity.value} | target={target}")
        lines.append(f"Fast-Path message: {alert.message}")
        if alert.details:
            kv = ", ".join(f"{k}={_fmt_value(v)}" for k, v in alert.details.items() if k != "data")
            lines.append(f"Fast-Path details: {kv}")
        lines.append(
            f"CONTEXT WINDOW: {self.total_frames} frames over {self.window_s * 1000:.0f} ms "
            f"({self.frames_before} before / trigger / {self.frames_after} after"
            f"{'' if self.context_complete else ', post-window cut short'}), "
            f"bus rate {self.bus_fps:.0f} frames/s"
        )
        if self.trigger_signals:
            lines.append(f"TRIGGER decoded: {_fmt_signals(self.trigger_signals)}")
        if self.trigger_previous_signals:
            lines.append(f"PREVIOUS same-ID frame: {_fmt_signals(self.trigger_previous_signals)}")
        lines.append("PER-ID EVIDENCE:")
        for s in self.ids:
            label = f"0x{s.can_id:03X}" + (f" {s.name} [{s.sender}]" if s.name else " (NOT IN DBC)")
            parts = [f"{s.count} frames", f"DLC {s.dlcs}"]
            if s.dlc_mismatches:
                parts.append(f"{s.dlc_mismatches} DLC mismatches")
            if s.mean_interval_ms is not None:
                timing = f"mean interval {s.mean_interval_ms:.1f} ms, jitter {s.jitter_ms:.1f} ms"
                if s.min_interval_ms is not None:
                    timing += f", min {s.min_interval_ms:.1f} ms"
                if s.expected_period_ms:
                    timing += f" (DBC period {s.expected_period_ms:.0f} ms"
                    timing += f", {s.rate_ratio:.1f}x rate)" if s.rate_ratio else ")"
                parts.append(timing)
            if (
                s.silent_at_end_ms is not None
                and s.expected_period_ms
                and s.silent_at_end_ms > 3 * s.expected_period_ms
            ):
                parts.append(f"SILENT for the last {s.silent_at_end_ms:.0f} ms of the window")
            lines.append(f"- {label}: " + "; ".join(parts))
            for name, st in s.signals.items():
                lines.append(
                    f"    {name}: {st.first:g} -> {st.last:g} {st.unit} "
                    f"(range {st.minimum:g}..{st.maximum:g}, max step {st.max_step:g})"
                )
            for c in s.counters:
                lines.append(
                    f"    counter {c.signal} (mod {c.modulus}): {c.in_sequence} in sequence, "
                    f"{c.duplicates} duplicates, {c.regressions} regressions, {c.gaps} gaps"
                )
            if s.undecodable:
                lines.append(f"    {s.undecodable} frames could not be decoded")
        if self.unknown_ids:
            shown = ", ".join(f"0x{i:03X}" for i in self.unknown_ids[:20])
            more = f" (+{len(self.unknown_ids) - 20} more)" if len(self.unknown_ids) > 20 else ""
            lines.append(f"UNKNOWN IDs (not in DBC): {len(self.unknown_ids)}: {shown}{more}")
        else:
            lines.append("UNKNOWN IDs (not in DBC): none")
        ef = self.error_frames
        if ef.count:
            lines.append(
                f"ERROR FRAMES: {ef.count}; classes {ef.classes}; protocol {ef.protocol_errors}; "
                f"max TEC {ef.max_tx_error_counter}, max REC {ef.max_rx_error_counter}"
            )
        else:
            lines.append("ERROR FRAMES: none")
        text = "\n".join(lines)
        return text if len(text) <= MAX_PROMPT_CHARS else text[: MAX_PROMPT_CHARS - 20] + "\n...[truncated]"


def _fmt_value(value: object) -> str:
    if isinstance(value, float):
        return f"{value:.3f}" if abs(value) >= 1e6 else f"{value:g}"  # epoch timestamps stay readable
    return str(value)


def _fmt_signals(values: dict[str, float]) -> str:
    return ", ".join(f"{k}={v:g}" for k, v in values.items())


def _decode(msg_def: DbcMessage, frame: CanFrame) -> dict[str, float] | None:
    if frame.dlc != msg_def.length:
        return None
    try:
        decoded = msg_def.decode(bytes.fromhex(frame.data), decode_choices=False, scaling=True)
    except Exception:  # noqa: BLE001 - corrupted payloads are evidence, not errors
        return None
    assert isinstance(decoded, dict)
    return {k: round(float(v), 4) for k, v in decoded.items()}  # type: ignore[arg-type]


def _counter_stats(name: str, modulus: int, values: list[int]) -> CounterStats:
    st = CounterStats(signal=name, modulus=modulus)
    for prev, cur in itertools.pairwise(values):
        step = (cur - prev) % modulus
        if step == 1:
            st.in_sequence += 1
        elif step == 0:
            st.duplicates += 1
        elif step > modulus // 2:
            st.regressions += 1
        else:
            st.gaps += 1
    return st


def decode_context(alert: AlertEvent, db: Database) -> DecodedContext:
    frames: list[CanFrame] = [*alert.context_before]
    if alert.trigger_frame is not None:
        frames.append(alert.trigger_frame)
    frames.extend(alert.context_after)
    frames.sort(key=lambda f: f.timestamp)

    defs = {m.frame_id: m for m in db.messages}
    by_id: dict[int, list[CanFrame]] = defaultdict(list)
    errors = ErrorFrameSummary()
    for f in frames:
        if f.is_error_frame:
            _add_error(errors, f)
        else:
            by_id[f.arbitration_id].append(f)

    summaries: list[IdSummary] = []
    window_end = frames[-1].timestamp if frames else 0.0
    for can_id in sorted(by_id):
        summary = _summarize_id(can_id, by_id[can_id], defs.get(can_id))
        summary.silent_at_end_ms = round((window_end - by_id[can_id][-1].timestamp) * 1000.0, 1)
        summaries.append(summary)

    window = frames[-1].timestamp - frames[0].timestamp if len(frames) > 1 else 0.0
    trigger_signals: dict[str, float] = {}
    previous: dict[str, float] = {}
    trig = alert.trigger_frame
    if trig is not None and not trig.is_error_frame and trig.arbitration_id in defs:
        msg_def = defs[trig.arbitration_id]
        trigger_signals = _decode(msg_def, trig) or {}
        prior = [f for f in alert.context_before if f.arbitration_id == trig.arbitration_id]
        if prior:
            previous = _decode(msg_def, prior[-1]) or {}

    affected: list[str] = []
    if alert.can_id is not None:
        target_def = defs.get(alert.can_id)
        affected.append(
            f"{target_def.senders[0]} (0x{alert.can_id:03X})"
            if target_def is not None and target_def.senders
            else f"0x{alert.can_id:03X}"
        )

    return DecodedContext(
        total_frames=len(frames),
        frames_before=len(alert.context_before),
        frames_after=len(alert.context_after),
        context_complete=alert.context_complete,
        window_s=window,
        bus_fps=(len(frames) / window) if window > 0 else 0.0,
        ids=summaries,
        unknown_ids=sorted(i for i in by_id if i not in defs),
        error_frames=errors,
        trigger_signals=trigger_signals,
        trigger_previous_signals=previous,
        affected_ecus=affected,
    )


def _add_error(errors: ErrorFrameSummary, f: CanFrame) -> None:
    errors.count += 1
    for bit, name in ERROR_CLASSES.items():
        if f.arbitration_id & bit:
            errors.classes[name] = errors.classes.get(name, 0) + 1
    data = bytes.fromhex(f.data)
    if len(data) >= 3 and f.arbitration_id & 0x008:
        for bit, name in PROT_TYPES.items():
            if data[2] & bit:
                errors.protocol_errors[name] = errors.protocol_errors.get(name, 0) + 1
    if len(data) >= 8:
        errors.max_tx_error_counter = max(errors.max_tx_error_counter or 0, data[6])
        errors.max_rx_error_counter = max(errors.max_rx_error_counter or 0, data[7])


def _summarize_id(can_id: int, frames: list[CanFrame], msg_def: DbcMessage | None) -> IdSummary:
    summary = IdSummary(can_id=can_id, count=len(frames), dlcs=sorted({f.dlc for f in frames}))
    if len(frames) > 1:
        intervals = [(b.timestamp - a.timestamp) * 1000.0 for a, b in itertools.pairwise(frames)]
        summary.mean_interval_ms = round(statistics.fmean(intervals), 3)
        summary.jitter_ms = round(statistics.pstdev(intervals), 3)
        summary.min_interval_ms = round(min(intervals), 3)
    if msg_def is None:
        return summary

    summary.name = msg_def.name
    summary.sender = msg_def.senders[0] if msg_def.senders else None
    summary.dlc_mismatches = sum(1 for f in frames if f.dlc != msg_def.length)
    if msg_def.cycle_time:
        summary.expected_period_ms = float(msg_def.cycle_time)
        if summary.mean_interval_ms:
            summary.rate_ratio = round(msg_def.cycle_time / summary.mean_interval_ms, 2)

    series: dict[str, list[float]] = defaultdict(list)
    for f in frames:
        values = _decode(msg_def, f)
        if values is None:
            summary.undecodable += 1
            continue
        for k, v in values.items():
            series[k].append(v)

    for sig in msg_def.signals:
        vals = series.get(sig.name)
        if not vals:
            continue
        is_counter = (
            COUNTER_NAME_RE.search(sig.name) is not None
            and sig.scale == 1
            and sig.offset == 0
            and not sig.is_signed
        )
        if is_counter:
            summary.counters.append(_counter_stats(sig.name, 1 << sig.length, [int(v) for v in vals]))
            continue
        steps = [abs(b - a) for a, b in itertools.pairwise(vals)]
        summary.signals[sig.name] = SignalStats(
            unit=sig.unit or "",
            first=vals[0],
            last=vals[-1],
            minimum=min(vals),
            maximum=max(vals),
            max_step=round(max(steps), 4) if steps else 0.0,
        )
    return summary
