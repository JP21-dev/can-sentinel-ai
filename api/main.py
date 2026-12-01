"""FastAPI backend: wires the Fast-Path IDS, the Slow-Path LangGraph agent, WebSockets and Discord.

Threads / loops::

    fast-path thread (own asyncio loop)          API thread (uvicorn asyncio loop)
    ─────────────────────────────────           ───────────────────────────────────────────────
    SocketCAN -> IDSListener -> AlertEvent ──►  ingest_alert -> IncidentStore -> diagnosis queue
    TrafficMeter -> BusStats (250 ms)      ──►  TelemetryHub -> WS /ws/telemetry
                                                diagnosis_worker -> DiagnosticAgent (LangGraph)
                                                                  -> DiscordNotifier (httpx)

Run::

    uvicorn api.main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any, Protocol, TypeVar

import can
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware

from ai_agent.config import AgentSettings
from api.alerts import DiscordNotifier
from api.config import ApiSettings
from api.hub import TelemetryHub
from api.incidents import IncidentStore
from api.runtime import FastPathRuntime
from api.schemas import (
    AlertEvent,
    AlertMessage,
    AttackType,
    BusStats,
    BusStatsMessage,
    Diagnosis,
    DiagnosisMessage,
    HealthResponse,
    IncidentMessage,
    IncidentRecord,
    IncidentStatus,
    SimulationResponse,
)
from ids_engine.config import IDSSettings
from simulator.inject_attacks import DEFAULT_DURATIONS, run_injection

log = logging.getLogger("api.main")

T = TypeVar("T")


class Diagnoser(Protocol):
    async def diagnose(self, alert: AlertEvent) -> Diagnosis: ...


class Services:
    """Everything the routes need; lives on ``app.state.services``. API-loop only (not thread-safe)."""

    def __init__(
        self,
        settings: ApiSettings,
        ids_settings: IDSSettings,
        *,
        agent: Diagnoser | None,
        notifier: DiscordNotifier,
    ) -> None:
        self.settings = settings
        self.ids_settings = ids_settings
        self.agent = agent
        self.notifier = notifier
        self.hub = TelemetryHub(settings.ws_client_queue_size)
        self.incidents = IncidentStore(settings.incident_history, settings.incident_merge_window_s)
        self.diagnosis_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=settings.diagnosis_queue_maxsize)
        self.runtime: FastPathRuntime | None = None
        self.kb_ready = False
        self.kb_error: str | None = None
        self.simulation_running: AttackType | None = None
        self.last_simulation_error: str | None = None
        self.diagnoses_completed = 0
        self._background: set[asyncio.Task[Any]] = set()

    # -- called on the API loop via call_soon_threadsafe from the Fast-Path thread ------

    def ingest_alert(self, alert: AlertEvent) -> None:
        incident, merged = self.incidents.add_alert(alert)
        self.hub.publish(AlertMessage(incident_id=incident.incident_id, merged=merged, data=alert))
        if merged:
            self.hub.publish(IncidentMessage(data=incident.without_context()))
            return
        if self.agent is None:
            incident = self.incidents.update(incident.incident_id, status=IncidentStatus.SKIPPED) or incident
        else:
            try:
                self.diagnosis_queue.put_nowait(incident.incident_id)
            except asyncio.QueueFull:
                # Back-pressure: keep the incident, skip the AI report. Never block the producer.
                incident = (
                    self.incidents.update(incident.incident_id, status=IncidentStatus.SKIPPED) or incident
                )
        self.hub.publish(IncidentMessage(data=incident.without_context()))

    def ingest_stats(self, stats: BusStats) -> None:
        self.hub.publish(BusStatsMessage(data=stats))

    # -- Slow Path worker ------------------------------------------------------------------

    async def diagnosis_worker(self) -> None:
        while True:
            incident_id = await self.diagnosis_queue.get()
            try:
                await self._diagnose(incident_id)
            except Exception:  # pragma: no cover - the agent is designed never to raise
                log.exception("diagnosis failed for %s", incident_id)
            finally:
                self.diagnosis_queue.task_done()

    async def _diagnose(self, incident_id: str) -> None:
        incident = self.incidents.update(incident_id, status=IncidentStatus.DIAGNOSING)
        if incident is None or self.agent is None:
            return
        self.hub.publish(IncidentMessage(data=incident.without_context()))
        diagnosis = await self.agent.diagnose(incident.alert)
        incident = self.incidents.update(incident_id, status=IncidentStatus.DIAGNOSED, diagnosis=diagnosis)
        if incident is None:  # evicted meanwhile
            return
        self.diagnoses_completed += 1
        self.hub.publish(DiagnosisMessage(incident_id=incident_id, data=diagnosis))
        self.hub.publish(IncidentMessage(data=incident.without_context()))
        if self.notifier.should_notify(incident):
            self.spawn(self._notify(incident))

    async def _notify(self, incident: IncidentRecord) -> None:
        if await self.notifier.notify(incident):
            updated = self.incidents.update(incident.incident_id, notified=True)
            if updated is not None:
                self.hub.publish(IncidentMessage(data=updated.without_context()))

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task

    async def cancel_background(self) -> None:
        for task in list(self._background):
            task.cancel()
        await asyncio.gather(*self._background, return_exceptions=True)


def _default_agent(agent_settings: AgentSettings, services: Services) -> Diagnoser:
    from ai_agent.graph import DiagnosticAgent  # heavy import only when the real agent is used
    from ai_agent.rag_store import init_knowledge_base

    agent = DiagnosticAgent(agent_settings, store=None)

    async def init_kb() -> None:
        # Retry until the embedding model is available: in Docker the models are usually pulled
        # *after* the stack starts. Diagnoses still run (without RAG) in the meantime.
        retry_s = services.settings.kb_retry_s
        while True:
            try:
                store, report = await asyncio.to_thread(init_knowledge_base, agent_settings)
            except Exception as exc:  # noqa: BLE001 - e.g. Ollama down or model not pulled yet
                services.kb_error = f"{type(exc).__name__}: {exc}"[:300]
                log.warning(
                    "Knowledge base unavailable (%s); retrying in %.0fs (diagnoses run without RAG)",
                    services.kb_error,
                    retry_s,
                )
                await asyncio.sleep(retry_s)
                continue
            agent.store = store
            services.kb_ready, services.kb_error = True, None
            log.info("Knowledge base ready: %d chunks (%d embedded)", store.count(), report.embedded)
            return

    services.spawn(init_kb())
    return agent


def create_app(
    *,
    settings: ApiSettings | None = None,
    ids_settings: IDSSettings | None = None,
    agent_settings: AgentSettings | None = None,
    agent: Diagnoser | None = None,
    notifier: DiscordNotifier | None = None,
    fast_path_bus: can.BusABC | None = None,
    start_fast_path: bool = True,
) -> FastAPI:
    settings = settings or ApiSettings()
    ids_settings = ids_settings or IDSSettings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        loop = asyncio.get_running_loop()
        services = Services(
            settings,
            ids_settings,
            agent=None,
            notifier=notifier
            or DiscordNotifier(
                settings.discord_webhook_url.get_secret_value(),
                min_severity=settings.alert_min_severity,
                timeout_s=settings.discord_timeout_s,
            ),
        )
        if agent is not None:
            services.agent, services.kb_ready = agent, True
        elif settings.agent_enabled:
            services.agent = _default_agent(agent_settings or AgentSettings(), services)
        app.state.services = services

        def threadsafe(fn: Callable[[T], None]) -> Callable[[T], None]:
            """Wrap an API-loop callback so the Fast-Path thread can call it."""

            def call(arg: T) -> None:
                with contextlib.suppress(RuntimeError):  # loop already closed during shutdown
                    loop.call_soon_threadsafe(fn, arg)

            return call

        worker = asyncio.create_task(services.diagnosis_worker(), name="diagnosis-worker")
        if start_fast_path:
            services.runtime = FastPathRuntime(
                ids_settings,
                on_alert=threadsafe(services.ingest_alert),
                on_stats=threadsafe(services.ingest_stats),
                stats_interval_s=settings.telemetry_interval_ms / 1000.0,
                bus=fast_path_bus,
            )
            await asyncio.to_thread(services.runtime.start)
        log.info(
            "API ready (fast path: %s)",
            "running"
            if services.runtime and services.runtime.running
            else services.runtime.error
            if services.runtime
            else "disabled",
        )
        try:
            yield
        finally:
            if services.runtime is not None:
                await asyncio.to_thread(services.runtime.stop)
            worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await worker
            await services.cancel_background()
            await services.notifier.aclose()

    app = FastAPI(title="CAN Sentinel AI", version="0.1.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def services_of(request: Request) -> Services:
        return request.app.state.services  # type: ignore[no-any-return]

    @app.get("/api/health", response_model=HealthResponse)
    async def health(request: Request) -> HealthResponse:
        s = services_of(request)
        running = s.runtime is not None and s.runtime.running
        return HealthResponse(
            status="ok" if running and s.kb_ready else "degraded",
            fast_path_running=running,
            fast_path_error=s.runtime.error if s.runtime else "fast path disabled",
            knowledge_base_ready=s.kb_ready,
            knowledge_base_error=s.kb_error,
            incidents=len(s.incidents),
            diagnosis_queue=s.diagnosis_queue.qsize(),
            websocket_clients=s.hub.client_count,
            simulation_running=s.simulation_running.value if s.simulation_running else None,
        )

    @app.get("/api/stats", response_model=BusStats | None)
    async def stats(request: Request) -> BusStats | None:
        return services_of(request).hub.latest_stats

    @app.get("/api/incidents", response_model=list[IncidentRecord])
    async def list_incidents(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        include_context: bool = False,
    ) -> list[IncidentRecord]:
        items = services_of(request).incidents.recent(limit)
        return items if include_context else [i.without_context() for i in items]

    @app.get("/api/incidents/{incident_id}", response_model=IncidentRecord)
    async def get_incident(request: Request, incident_id: str) -> IncidentRecord:
        incident = services_of(request).incidents.get(incident_id)
        if incident is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
        return incident

    @app.post(
        "/api/simulate/{attack_type}",
        response_model=SimulationResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def simulate(
        request: Request,
        attack_type: AttackType,
        duration: Annotated[float | None, Query(gt=0)] = None,
    ) -> SimulationResponse:
        s = services_of(request)
        if not s.settings.simulation_enabled:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "simulation is disabled (SIMULATION_ENABLED=false)"
            )
        if s.simulation_running is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"simulation '{s.simulation_running.value}' already running"
            )
        duration_s = min(
            duration or DEFAULT_DURATIONS[attack_type.value], s.settings.simulation_max_duration_s
        )
        s.simulation_running = attack_type
        s.last_simulation_error = None

        async def run() -> None:
            try:
                await asyncio.to_thread(
                    run_injection,
                    attack_type.value,
                    interface=s.ids_settings.can_interface,
                    channel=s.ids_settings.can_channel,
                    duration=duration_s,
                    dbc=s.ids_settings.dbc_path,
                )
            except Exception as exc:  # noqa: BLE001 - reported via /api/health logs
                s.last_simulation_error = f"{type(exc).__name__}: {exc}"
                log.warning("simulation %s failed: %s", attack_type.value, s.last_simulation_error)
            finally:
                s.simulation_running = None

        s.spawn(run())
        return SimulationResponse(
            attack_type=attack_type,
            duration_s=duration_s,
            interface=s.ids_settings.can_interface,
            channel=s.ids_settings.can_channel,
            started_at=datetime.now(UTC),
        )

    @app.websocket("/ws/telemetry")
    async def telemetry(ws: WebSocket) -> None:
        s: Services = ws.app.state.services
        await ws.accept()
        client_id, queue = s.hub.register()

        async def sender() -> None:
            while True:
                await ws.send_text(await queue.get())

        async def receiver() -> None:
            while True:  # we ignore client messages; this detects disconnects
                await ws.receive_text()

        tasks = [asyncio.create_task(sender()), asyncio.create_task(receiver())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except WebSocketDisconnect:  # pragma: no cover
            pass
        finally:
            s.hub.unregister(client_id)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    return app


def _configure_logging() -> None:
    level = ApiSettings().log_level.upper()
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


app = create_app()


def main() -> None:
    import uvicorn

    _configure_logging()
    settings = ApiSettings()
    started = time.perf_counter()
    uvicorn.run("api.main:app", host=settings.api_host, port=settings.api_port, log_level="info")
    log.info("API stopped after %.0fs", time.perf_counter() - started)


if __name__ == "__main__":
    main()
