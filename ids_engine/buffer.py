"""Bounded, thread- and asyncio-safe ring buffer of the most recent raw CAN frames."""

from __future__ import annotations

import threading
from collections import deque

import can


class FrameRingBuffer:
    """Keeps the last ``capacity`` frames (default 100) with O(1) append.

    Every append returns a monotonically increasing sequence number, which the listener
    uses to know exactly when ``N`` frames have arrived after an alert trigger.

    A ``threading.Lock`` guards all access. It is never held across an ``await`` so it is
    safe both from python-can's notifier thread and from coroutines on the event loop.
    """

    __slots__ = ("_frames", "_lock", "_seq")

    def __init__(self, capacity: int = 100) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        self._frames: deque[can.Message] = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self._seq = 0

    @property
    def capacity(self) -> int:
        maxlen = self._frames.maxlen
        assert maxlen is not None
        return maxlen

    @property
    def seq(self) -> int:
        """Total number of frames ever appended (sequence number of the newest frame)."""
        with self._lock:
            return self._seq

    def __len__(self) -> int:
        with self._lock:
            return len(self._frames)

    def append(self, frame: can.Message) -> int:
        with self._lock:
            self._frames.append(frame)
            self._seq += 1
            return self._seq

    def last(self, n: int) -> list[can.Message]:
        """Return up to the ``n`` newest frames, oldest first."""
        if n <= 0:
            return []
        with self._lock:
            size = len(self._frames)
            if n >= size:
                return list(self._frames)
            # deque supports O(1) indexing at the ends; slicing a short tail is cheap.
            return [self._frames[i] for i in range(size - n, size)]

    def snapshot(self) -> list[can.Message]:
        with self._lock:
            return list(self._frames)

    def clear(self) -> None:
        with self._lock:
            self._frames.clear()
