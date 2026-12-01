"""Fast-Path SocketCAN listener.

``can.Bus`` -> ``can.Notifier`` -> ``can.AsyncBufferedReader`` -> :meth:`IDSListener.handle_frame`
(ring buffer + deterministic detectors) -> Pydantic ``AlertEvent`` on a bounded ``asyncio.Queue``.

Each alert carries a context window of ``ids_context_frames`` (default 50) frames before the
trigger and the same number after it. Post-trigger frames are collected without blocking:
the alert is held as "pending" and emitted once 50 more frames have arrived (or after
``ids_context_timeout_s`` with a partial window, ``context_complete=False``).

Run standalone (prints alerts as JSON lines)::

    python -m ids_engine.listener
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from dataclasses import dataclass, field

import can

from api.schemas import AlertEvent, CanFrame
from ids_engine.buffer import FrameRingBuffer
from ids_engine.config import IDSSettings
from ids_engine.detectors import Detection, FastPathIDS, build_ids
from ids_engine.stats import TrafficMeter

log = logging.getLogger("ids_engine.listener")

FRAME_BUDGET_NS = 1_000_000  # 1 ms
MAX_PENDING_ALERTS = 64


def frame_to_model(frame: can.Message) -> CanFrame:
    return CanFrame(
        timestamp=frame.timestamp,
        arbitration_id=frame.arbitration_id,
        is_extended_id=frame.is_extended_id,
        is_error_frame=frame.is_error_frame,
        is_remote_frame=frame.is_remote_frame,
        dlc=frame.dlc,
        data=bytes(frame.data).hex(),
        channel=None if frame.channel is None else str(frame.channel),
    )


@dataclass(slots=True)
class ListenerStats:
    frames: int = 0
    alerts_detected: int = 0
    alerts_emitted: int = 0
    alerts_dropped: int = 0
    frames_over_budget: int = 0
    max_frame_ns: int = 0
    total_frame_ns: int = 0

    @property
    def mean_frame_us(self) -> float:
        return self.total_frame_ns / self.frames / 1000.0 if self.frames else 0.0

    @property
    def max_frame_us(self) -> float:
        return self.max_frame_ns / 1000.0


@dataclass(slots=True)
class _PendingAlert:
    detection: Detection
    trigger: can.Message | None
    seq: int  # buffer sequence number of the trigger (or of the newest frame for timer alerts)
    before: list[can.Message]
    opened_at: float = field(default_factory=time.monotonic)


class IDSListener:
    def __init__(
        self,
        settings: IDSSettings | None = None,
        *,
        ids: FastPathIDS | None = None,
        bus: can.BusABC | None = None,
        alerts: asyncio.Queue[AlertEvent] | None = None,
    ) -> None:
        self.settings = settings or IDSSettings()
        self.ids = ids or build_ids(self.settings)
        self.buffer = FrameRingBuffer(self.settings.ids_frame_buffer_size)
        self.alerts: asyncio.Queue[AlertEvent] = alerts or asyncio.Queue(
            maxsize=self.settings.ids_event_queue_maxsize
        )
        self.stats = ListenerStats()
        self.meter = TrafficMeter(bitrate=self.settings.can_bitrate)
        self._bus = bus
        self._ctx = self.settings.ids_context_frames
        self._pending: deque[_PendingAlert] = deque()
        self._fit_task: asyncio.Task[bool] | None = None
        self._reader: can.AsyncBufferedReader | None = None
        self.timeout_checks_deferred = 0

    # -- hot path (sync, no awaits) ----------------------------------------------------

    def handle_frame(self, frame: can.Message) -> None:
        t0 = time.perf_counter_ns()
        seq = self.buffer.append(frame)
        self.meter.observe(frame)
        detections = self.ids.process(frame)
        if detections:
            before = self.buffer.last(self._ctx + 1)[:-1] if self._ctx else []
            for det in detections:
                self._open(det, frame, seq, before)
        if self._pending:
            self._flush_ready()
        elapsed = time.perf_counter_ns() - t0
        st = self.stats
        st.frames += 1
        st.total_frame_ns += elapsed
        if elapsed > st.max_frame_ns:
            st.max_frame_ns = elapsed
        if elapsed > FRAME_BUDGET_NS:
            st.frames_over_budget += 1

    def _open(self, det: Detection, trigger: can.Message | None, seq: int, before: list[can.Message]) -> None:
        self.stats.alerts_detected += 1
        self._pending.append(_PendingAlert(det, trigger, seq, before))
        if len(self._pending) > MAX_PENDING_ALERTS:
            self._emit(self._pending.popleft(), complete=False)

    def _flush_ready(self) -> None:
        head_seq = self.buffer.seq
        while self._pending and head_seq - self._pending[0].seq >= self._ctx:
            self._emit(self._pending.popleft(), complete=True)

    def _emit(self, pending: _PendingAlert, *, complete: bool) -> None:
        n_after = min(self.buffer.seq - pending.seq, self._ctx)
        after = self.buffer.last(n_after) if n_after > 0 else []
        det = pending.detection
        event = AlertEvent(
            detected_at=det.timestamp,
            alert_type=det.alert_type,
            severity=det.severity,
            can_id=det.can_id,
            message=det.message,
            details=det.details,
            trigger_frame=frame_to_model(pending.trigger) if pending.trigger is not None else None,
            context_before=[frame_to_model(f) for f in pending.before],
            context_after=[frame_to_model(f) for f in after],
            context_complete=complete and n_after == self._ctx,
        )
        try:
            self.alerts.put_nowait(event)
            self.stats.alerts_emitted += 1
        except asyncio.QueueFull:
            # Back-pressure from consumers must never block the Fast Path.
            self.stats.alerts_dropped += 1

    # -- housekeeping (timer task) -----------------------------------------------------

    def _open_timer_alerts(self, detections: list[Detection]) -> None:
        if not detections:
            return
        seq = self.buffer.seq
        before = self.buffer.last(self._ctx)
        for det in detections:
            self._open(det, None, seq, before)

    async def housekeeping_once(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        ids = self.ids
        # If received frames are still queued (the loop was delayed by GC/CPU/GIL), process them first:
        # checking heartbeats against wall-clock time now would raise false "missing" alerts.
        if self._reader is not None and not self._reader.buffer.empty():
            self.timeout_checks_deferred += 1
        else:
            self._open_timer_alerts(ids.check_timeouts(now))

        stats = ids.roll_window(now)
        if ids.ml_needs_fit and self._fit_task is None:
            self._fit_task = asyncio.create_task(asyncio.to_thread(ids.fit_window_model))
        if stats is not None:
            raw = await asyncio.to_thread(ids.score_window, stats)
            admitted = ids.admit(raw) if raw is not None else None
            if admitted is not None:
                self._open_timer_alerts([admitted])

        deadline = time.monotonic() - self.settings.ids_context_timeout_s
        while self._pending and self._pending[0].opened_at < deadline:
            self._emit(self._pending.popleft(), complete=False)

    async def _housekeeping(self) -> None:
        period = self.settings.ids_tick_ms / 1000.0
        while True:
            await asyncio.sleep(period)
            try:
                await self.housekeeping_once()
            except Exception:  # pragma: no cover - keep the IDS alive no matter what
                log.exception("housekeeping failed")

    # -- main loop ---------------------------------------------------------------------

    async def run(self) -> None:
        """Consume frames until cancelled."""
        loop = asyncio.get_running_loop()
        owns_bus = self._bus is None
        bus = self._bus or can.Bus(interface=self.settings.can_interface, channel=self.settings.can_channel)
        reader = can.AsyncBufferedReader()
        self._reader = reader
        notifier = can.Notifier(bus, [reader], loop=loop)
        housekeeping = asyncio.create_task(self._housekeeping())
        log.info(
            "IDS listening on %s:%s (baseline %.1fs)",
            self.settings.can_interface,
            self.settings.can_channel,
            self.settings.ids_baseline_seconds,
        )
        try:
            async for frame in reader:
                self.handle_frame(frame)
        finally:
            housekeeping.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await housekeeping
            if self._fit_task is not None:
                with contextlib.suppress(Exception, asyncio.CancelledError):
                    await self._fit_task
            notifier.stop()
            if owns_bus:
                bus.shutdown()


async def _print_alerts(listener: IDSListener) -> None:
    while True:
        alert = await listener.alerts.get()
        print(alert.model_dump_json(exclude={"context_before", "context_after"}), flush=True)


async def _amain() -> None:
    listener = IDSListener()
    printer = asyncio.create_task(_print_alerts(listener))
    try:
        await listener.run()
    finally:
        printer.cancel()
        s = listener.stats
        log.info(
            "frames=%d alerts=%d dropped=%d mean=%.1fus max=%.1fus over_budget=%d",
            s.frames,
            s.alerts_emitted,
            s.alerts_dropped,
            s.mean_frame_us,
            s.max_frame_us,
            s.frames_over_budget,
        )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_amain())


if __name__ == "__main__":
    main()
