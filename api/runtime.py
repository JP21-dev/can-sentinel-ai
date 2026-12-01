"""Runs the Fast-Path IDS in a dedicated thread with its own asyncio event loop.

Isolation: the API's loop (HTTP, WebSockets, JSON serialization, LangGraph agent) can never delay
frame processing, and the Fast Path never awaits anything from the Slow Path. Communication is
one-way: the Fast-Path thread hands immutable ``AlertEvent`` / ``BusStats`` objects to callbacks,
which the API wraps with ``loop.call_soon_threadsafe``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
from collections.abc import Callable

import can

from api.schemas import AlertEvent, BusStats
from ids_engine.config import IDSSettings
from ids_engine.listener import IDSListener

log = logging.getLogger("api.runtime")

AlertCallback = Callable[[AlertEvent], None]
StatsCallback = Callable[[BusStats], None]


def _senders_by_id(listener: IDSListener) -> dict[int, str]:
    db = listener.ids.db
    if db is None:
        return {}
    return {m.frame_id: m.senders[0] for m in db.messages if m.senders}


def bus_stats_from(listener: IDSListener) -> BusStats:
    """Sample the listener's meter. Must run on the Fast-Path loop (meter is single-threaded)."""
    sample = listener.meter.sample()
    st = listener.stats
    senders = _senders_by_id(listener)
    active = listener.meter.active_id_set()
    active_ecus = {senders[i] for i in active if i in senders}
    return BusStats(
        timestamp=sample.timestamp,
        fps=round(sample.fps, 1),
        bus_load_pct=round(sample.bus_load_pct, 2),
        active_ids=sample.active_ids,
        active_ecus=len(active_ecus),
        known_ecus=len(set(senders.values())),
        total_frames=sample.total_frames,
        error_frames=sample.error_frames,
        learning=listener.ids.learning,
        mean_frame_us=round(st.mean_frame_us, 2),
        max_frame_us=round(st.max_frame_us, 2),
        alerts_emitted=st.alerts_emitted,
        alerts_dropped=st.alerts_dropped,
    )


class FastPathRuntime:
    def __init__(
        self,
        settings: IDSSettings,
        *,
        on_alert: AlertCallback,
        on_stats: StatsCallback,
        stats_interval_s: float = 0.25,
        bus: can.BusABC | None = None,
    ) -> None:
        self.settings = settings
        self._on_alert = on_alert
        self._on_stats = on_stats
        self._stats_interval = stats_interval_s
        self._bus = bus
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._started = threading.Event()
        self.listener: IDSListener | None = None
        self.error: str | None = None
        self.running = False

    # -- lifecycle (called from the API thread) ----------------------------------------

    def start(self, timeout_s: float = 10.0) -> None:
        """Start the thread and wait until the bus is open (or failed). Never raises on bus errors."""
        self._thread = threading.Thread(target=self._thread_main, name="fast-path", daemon=True)
        self._thread.start()
        if not self._started.wait(timeout_s):
            self.error = "fast path did not start in time"

    def stop(self, timeout_s: float = 5.0) -> None:
        loop, stop = self._loop, self._stop
        if loop is not None and stop is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop.set)
        if self._thread is not None:
            self._thread.join(timeout_s)

    # -- fast-path thread ------------------------------------------------------------

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            loop.run_until_complete(self._main())
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            log.exception("fast path crashed")
        finally:
            self.running = False
            self._started.set()
            loop.close()

    async def _main(self) -> None:
        self._stop = asyncio.Event()
        owns_bus = self._bus is None
        try:
            bus = self._bus or can.Bus(
                interface=self.settings.can_interface, channel=self.settings.can_channel
            )
            listener = IDSListener(self.settings, bus=bus)
        except Exception as exc:  # noqa: BLE001 - e.g. vcan0 missing / no permission
            self.error = f"{type(exc).__name__}: {exc}"
            log.error(
                "Fast path could not open %s:%s: %s",
                self.settings.can_interface,
                self.settings.can_channel,
                self.error,
            )
            self._started.set()
            return
        self.listener = listener
        tasks = [
            asyncio.create_task(listener.run(), name="ids-listener"),
            asyncio.create_task(self._pump_alerts(listener), name="ids-alert-pump"),
            asyncio.create_task(self._publish_stats(listener), name="ids-stats"),
        ]
        stop_wait = asyncio.create_task(self._stop.wait())
        self.running = True
        self._started.set()
        try:
            done, _ = await asyncio.wait([tasks[0], stop_wait], return_when=asyncio.FIRST_COMPLETED)
            failure = tasks[0].exception() if tasks[0] in done else None
            if failure is not None:
                self.error = f"{type(failure).__name__}: {failure}"
                log.error("IDS listener stopped: %s", self.error)
        finally:
            self.running = False
            for t in (*tasks, stop_wait):
                t.cancel()
            await asyncio.gather(*tasks, stop_wait, return_exceptions=True)
            if owns_bus:
                bus.shutdown()

    async def _pump_alerts(self, listener: IDSListener) -> None:
        while True:
            alert = await listener.alerts.get()
            try:
                self._on_alert(alert)
            except Exception:  # pragma: no cover - a consumer bug must not kill the Fast Path
                log.exception("alert callback failed")

    async def _publish_stats(self, listener: IDSListener) -> None:
        bus_stats_from(listener)  # prime the meter's interval
        while True:
            await asyncio.sleep(self._stats_interval)
            try:
                self._on_stats(bus_stats_from(listener))
            except Exception:  # pragma: no cover
                log.exception("stats callback failed")
