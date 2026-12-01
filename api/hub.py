"""WebSocket fan-out. Each client has its own bounded queue; slow clients lose their oldest messages
instead of slowing down publishers (which run on the API loop, never the Fast Path)."""

from __future__ import annotations

import asyncio
import contextlib
import itertools

from pydantic import BaseModel

from api.schemas import BusStats, BusStatsMessage


class TelemetryHub:
    def __init__(self, client_queue_size: int = 256) -> None:
        self._queue_size = client_queue_size
        self._clients: dict[int, asyncio.Queue[str]] = {}
        self._ids = itertools.count(1)
        self.latest_stats: BusStats | None = None
        self.dropped = 0

    @property
    def client_count(self) -> int:
        return len(self._clients)

    def register(self) -> tuple[int, asyncio.Queue[str]]:
        client_id = next(self._ids)
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=self._queue_size)
        if self.latest_stats is not None:
            queue.put_nowait(BusStatsMessage(data=self.latest_stats).model_dump_json())
        self._clients[client_id] = queue
        return client_id, queue

    def unregister(self, client_id: int) -> None:
        self._clients.pop(client_id, None)

    def publish(self, message: BaseModel) -> None:
        """Serialize once, enqueue for every client. Non-blocking."""
        if isinstance(message, BusStatsMessage):
            self.latest_stats = message.data
        if not self._clients:
            return
        text = message.model_dump_json()
        for queue in self._clients.values():
            if queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
                    self.dropped += 1
            queue.put_nowait(text)
