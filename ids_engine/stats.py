"""Bus traffic meter: O(1) per frame on the hot path, sampled periodically for ``BusStats``.

Not thread-safe by design: ``observe`` and ``sample`` must run on the same event loop (the Fast-Path
loop). Consumers in other threads receive immutable ``BusStats`` snapshots instead.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import can

# Classic CAN frame length without bit stuffing: SOF..EOF + 3-bit intermission.
_STD_OVERHEAD_BITS = 47  # 11-bit identifier
_EXT_OVERHEAD_BITS = 67  # 29-bit identifier
# Average stuffing overhead for random payloads is roughly 10 % of the stuffable bits.
_STUFF_FACTOR = 1.1


def frame_bits(frame: can.Message) -> float:
    if frame.is_error_frame:
        return 20.0  # 6-12 bit error flag + 8 bit delimiter (+ intermission) - approximate
    overhead = _EXT_OVERHEAD_BITS if frame.is_extended_id else _STD_OVERHEAD_BITS
    data_bits = 0 if frame.is_remote_frame else 8 * frame.dlc
    return (overhead - 13 + data_bits) * _STUFF_FACTOR + 13  # CRC delim/ACK/EOF/IFS are not stuffed


@dataclass(frozen=True, slots=True)
class TrafficSample:
    timestamp: float
    interval_s: float
    fps: float
    bus_load_pct: float
    active_ids: int
    total_frames: int
    error_frames: int


class TrafficMeter:
    def __init__(self, bitrate: int = 500_000, active_window_s: float = 1.0, max_ids: int = 4096) -> None:
        self.bitrate = bitrate
        self.active_window_s = active_window_s
        self._max_ids = max_ids
        self.total_frames = 0
        self.error_frames = 0
        self._bits = 0.0
        self._last_seen: dict[int, float] = {}
        self._prev_frames = 0
        self._prev_bits = 0.0
        self._prev_time: float | None = None

    def observe(self, frame: can.Message) -> None:
        self.total_frames += 1
        self._bits += frame_bits(frame)
        if frame.is_error_frame:
            self.error_frames += 1
            return
        if len(self._last_seen) < self._max_ids or frame.arbitration_id in self._last_seen:
            self._last_seen[frame.arbitration_id] = time.monotonic()

    def active_id_set(self) -> frozenset[int]:
        """IDs seen within ``active_window_s`` as of the last ``sample()`` (same thread only)."""
        return frozenset(self._last_seen)

    def sample(self, now: float | None = None) -> TrafficSample:
        mono = time.monotonic()
        prev = self._prev_time
        interval = (mono - prev) if prev is not None else 0.0
        frames = self.total_frames - self._prev_frames
        bits = self._bits - self._prev_bits
        self._prev_time, self._prev_frames, self._prev_bits = mono, self.total_frames, self._bits

        cutoff = mono - self.active_window_s
        stale = [k for k, t in self._last_seen.items() if t < cutoff]
        for k in stale:
            del self._last_seen[k]

        fps = frames / interval if interval > 0 else 0.0
        load = 100.0 * bits / (interval * self.bitrate) if interval > 0 else 0.0
        return TrafficSample(
            timestamp=time.time() if now is None else now,
            interval_s=interval,
            fps=fps,
            bus_load_pct=min(load, 100.0),
            active_ids=len(self._last_seen),
            total_frames=self.total_frames,
            error_frames=self.error_frames,
        )
