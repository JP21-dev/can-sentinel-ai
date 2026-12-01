"""API tests with FastAPI's TestClient.

The real Fast Path runs (in its own thread) on a python-can ``virtual`` bus, the Slow Path is a fake
agent (no Ollama), and Discord is an ``httpx.MockTransport`` (no network).
"""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import can
import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.testclient import WebSocketTestSession

from ai_agent.test_run import build_bus_off_alert, build_spoof_alert
from api.alerts import COLOR_AMBER, COLOR_GREY, COLOR_RED, DiscordNotifier, build_embed_payload
from api.config import ApiSettings
from api.incidents import IncidentStore
from api.main import Services, create_app
from api.schemas import (
    AlertEvent,
    AlertType,
    AttackVector,
    Classification,
    Diagnosis,
    DiagnosticReport,
    IncidentRecord,
    IncidentStatus,
    Severity,
)
from ids_engine.config import IDSSettings
from ids_engine.stats import TrafficMeter
from simulator.replay import BaselineTraffic, load_dbc, replay

# --------------------------------------------------------------------------------------
# Fakes & helpers
# --------------------------------------------------------------------------------------


def make_diagnosis(alert: AlertEvent, severity: Severity = Severity.HIGH) -> Diagnosis:
    fault = alert.alert_type in (AlertType.MISSING_PERIODIC, AlertType.ERROR_FRAME)
    report = DiagnosticReport(
        classification=Classification.HARDWARE_BUS_FAULT if fault else Classification.SECURITY_INTRUSION,
        attack_vector=AttackVector.NONE if fault else AttackVector.SPOOFING,
        severity=severity,
        confidence=0.9,
        root_cause=f"fake diagnosis of {alert.alert_type.value}",
        recommended_action="check things",
        affected_ecus=["ABS (0x200)"],
    )
    now = datetime.now(UTC)
    return Diagnosis(
        alert_id=alert.alert_id,
        alert_type=alert.alert_type,
        alert_severity=alert.severity,
        alert_message=alert.message,
        can_id=alert.can_id,
        trigger_frame=alert.trigger_frame,
        detected_at=alert.detected_at,
        alert_created_at=alert.created_at,
        diagnosed_at=now,
        latency_ms=1.0,
        report=report,
        evidence_summary="fake",
        model="fake-model",
    )


class FakeAgent:
    def __init__(self, delay: float = 0.0, severity: Severity = Severity.HIGH) -> None:
        self.delay = delay
        self.severity = severity
        self.calls: list[AlertEvent] = []

    async def diagnose(self, alert: AlertEvent) -> Diagnosis:
        self.calls.append(alert)
        if self.delay:
            await asyncio.sleep(self.delay)
        return make_diagnosis(alert, self.severity)


def virtual_ids_settings(channel: str, **overrides: Any) -> IDSSettings:
    values: dict[str, Any] = {
        "can_interface": "virtual",
        "can_channel": channel,
        "ids_baseline_seconds": 0.6,
        "ids_isoforest_enabled": False,
    }
    values.update(overrides)
    return IDSSettings(**values)


def api_settings(**overrides: Any) -> ApiSettings:
    values: dict[str, Any] = {
        "discord_webhook_url": "",
        "telemetry_interval_ms": 50,
        "incident_merge_window_s": 10.0,
    }
    values.update(overrides)
    return ApiSettings(**values)


@pytest.fixture
def channel() -> str:
    return f"api-test-{uuid.uuid4().hex}"


@pytest.fixture(scope="module")
def spoof_alert() -> AlertEvent:
    return asyncio.run(build_spoof_alert())


@pytest.fixture(scope="module")
def bus_off_alert() -> AlertEvent:
    return asyncio.run(build_bus_off_alert())


class BaselineSender:
    """Background thread replaying baseline traffic onto a virtual channel."""

    def __init__(self, channel: str, duration: float = 15.0) -> None:
        self._channel = channel
        self._duration = duration
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[int] | None = None

    def _run(self) -> None:
        async def main() -> None:
            with can.Bus(interface="virtual", channel=self._channel) as bus:
                self._task = asyncio.create_task(
                    replay(bus, BaselineTraffic(load_dbc()), duration=self._duration)
                )
                try:
                    await self._task
                except asyncio.CancelledError:
                    pass

        self._loop = asyncio.new_event_loop()
        self._loop.run_until_complete(main())
        self._loop.close()

    def __enter__(self) -> BaselineSender:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._loop is not None and self._task is not None:
            self._loop.call_soon_threadsafe(self._task.cancel)
        self._thread.join(5)


def wait_until(predicate: Callable[[], bool], timeout: float = 5.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("condition not met in time")


def receive_until(
    ws: WebSocketTestSession, predicate: Callable[[dict[str, Any]], bool], max_messages: int = 500
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read messages (bus_stats keep arriving every 50 ms, so this cannot block forever)."""
    seen: list[dict[str, Any]] = []
    for _ in range(max_messages):
        msg = ws.receive_json()
        seen.append(msg)
        if predicate(msg):
            return msg, seen
    raise AssertionError(f"no matching message in {max_messages}: {[m['type'] for m in seen][-20:]}")


def services(client: TestClient) -> Services:
    return client.app.state.services  # type: ignore[attr-defined,no-any-return]


@pytest.fixture
def client_factory(channel: str) -> Iterator[Callable[..., TestClient]]:
    clients: list[TestClient] = []

    def factory(**kwargs: Any) -> TestClient:
        kwargs.setdefault("settings", api_settings())
        kwargs.setdefault("ids_settings", virtual_ids_settings(channel))
        kwargs.setdefault("agent", FakeAgent())
        client = TestClient(create_app(**kwargs))
        client.__enter__()
        clients.append(client)
        return client

    yield factory
    for c in clients:
        c.__exit__(None, None, None)


# --------------------------------------------------------------------------------------
# Startup, health, CORS
# --------------------------------------------------------------------------------------


def test_app_starts_cleanly_with_fast_path_running(client_factory: Callable[..., TestClient]) -> None:
    client = client_factory()
    body = client.get("/api/health").json()
    assert body["fast_path_running"] is True and body["fast_path_error"] is None
    assert body["status"] == "ok" and body["knowledge_base_ready"] is True
    assert client.get("/api/incidents").json() == []
    assert client.get("/openapi.json").status_code == 200


def test_cors_allows_web_ui_origin(client_factory: Callable[..., TestClient]) -> None:
    client = client_factory()
    resp = client.options(
        "/api/incidents",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"},
    )
    assert resp.status_code == 200
    assert resp.headers["access-control-allow-origin"] == "http://localhost:3000"
    other = client.options(
        "/api/incidents", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"}
    )
    assert "access-control-allow-origin" not in other.headers


def test_degraded_but_running_when_can_interface_unavailable(
    client_factory: Callable[..., TestClient],
) -> None:
    client = client_factory(ids_settings=IDSSettings(can_interface="socketcan", can_channel="nosuchcan0"))
    body = client.get("/api/health").json()
    assert body["status"] == "degraded" and body["fast_path_running"] is False
    assert body["fast_path_error"]
    assert client.get("/api/incidents").status_code == 200  # API still serves


# --------------------------------------------------------------------------------------
# WebSocket telemetry + alert -> diagnosis pipeline
# --------------------------------------------------------------------------------------


def test_ws_streams_live_bus_stats(client_factory: Callable[..., TestClient], channel: str) -> None:
    client = client_factory()
    with BaselineSender(channel), client.websocket_connect("/ws/telemetry") as ws:
        msg, _ = receive_until(ws, lambda m: m["type"] == "bus_stats" and m["data"]["fps"] > 50)
    stats = msg["data"]
    assert stats["active_ids"] == 4  # 0x100, 0x200, 0x300, 0x400
    assert stats["active_ecus"] == stats["known_ecus"] == 4  # ECM, ABS, EPS, BCM
    assert 0 < stats["bus_load_pct"] < 20  # ~130 fps of 8-byte frames at 500 kbit/s
    assert stats["mean_frame_us"] < 1000
    assert client.get("/api/stats").json()["active_ids"] >= 1


def test_alert_flows_to_diagnosis_over_ws_and_rest(
    client_factory: Callable[..., TestClient], spoof_alert: AlertEvent
) -> None:
    agent = FakeAgent()
    client = client_factory(agent=agent)
    with client.websocket_connect("/ws/telemetry") as ws:
        client.portal.call(services(client).ingest_alert, spoof_alert)  # type: ignore[union-attr]
        alert_msg = ws.receive_json()
        assert alert_msg["type"] == "alert" and alert_msg["merged"] is False
        assert alert_msg["data"]["alert_id"] == spoof_alert.alert_id
        assert len(alert_msg["data"]["context_before"]) == 50
        incident_id = alert_msg["incident_id"]
        diag_msg, seen = receive_until(ws, lambda m: m["type"] == "diagnosis")
        statuses = [m["data"]["status"] for m in seen if m["type"] == "incident"]
        assert statuses[:2] == ["queued", "diagnosing"]
        assert diag_msg["incident_id"] == incident_id
        assert diag_msg["data"]["report"]["classification"] == "SECURITY_INTRUSION"
        final, _ = receive_until(ws, lambda m: m["type"] == "incident")
        assert final["data"]["status"] == "diagnosed"

    assert len(agent.calls) == 1
    listing = client.get("/api/incidents").json()
    assert len(listing) == 1 and listing[0]["incident_id"] == incident_id
    assert listing[0]["status"] == "diagnosed"
    assert listing[0]["diagnosis"]["report"]["attack_vector"] == "spoofing"
    assert listing[0]["alert"]["context_before"] == []  # light by default
    full = client.get(f"/api/incidents/{incident_id}").json()
    assert len(full["alert"]["context_before"]) == 50 and len(full["alert"]["context_after"]) == 50
    assert len(client.get("/api/incidents?include_context=true").json()[0]["alert"]["context_after"]) == 50
    assert client.get("/api/incidents/nope").status_code == 404


def test_repeat_alerts_are_merged_into_one_incident(
    client_factory: Callable[..., TestClient], spoof_alert: AlertEvent
) -> None:
    agent = FakeAgent()
    client = client_factory(agent=agent)
    s = services(client)
    repeat = spoof_alert.model_copy(update={"alert_id": "repeat", "detected_at": spoof_alert.detected_at + 2})
    later = spoof_alert.model_copy(update={"alert_id": "later", "detected_at": spoof_alert.detected_at + 60})
    for a in (spoof_alert, repeat, later):
        client.portal.call(s.ingest_alert, a)  # type: ignore[union-attr]
    wait_until(lambda: s.diagnoses_completed == 2)
    incidents = client.get("/api/incidents").json()
    assert [i["occurrences"] for i in incidents] == [1, 2]  # newest first
    assert incidents[1]["related_alert_ids"] == ["repeat"]
    assert len(agent.calls) == 2


def test_full_diagnosis_queue_skips_instead_of_blocking(
    client_factory: Callable[..., TestClient], spoof_alert: AlertEvent, bus_off_alert: AlertEvent
) -> None:
    client = client_factory(agent=FakeAgent(delay=0.5), settings=api_settings(diagnosis_queue_maxsize=1))
    s = services(client)
    alerts = [
        spoof_alert,
        bus_off_alert,
        spoof_alert.model_copy(update={"alert_type": AlertType.UNKNOWN_ID, "can_id": 0x7FF}),
    ]
    t0 = time.perf_counter()
    for a in alerts:
        client.portal.call(s.ingest_alert, a)  # type: ignore[union-attr]
    assert time.perf_counter() - t0 < 0.4  # producer never waited for the slow agent
    statuses = sorted(i["status"] for i in client.get("/api/incidents").json())
    assert statuses.count("skipped") == 1


# --------------------------------------------------------------------------------------
# Simulation endpoint (real Fast Path on the virtual bus)
# --------------------------------------------------------------------------------------


def test_simulate_dos_end_to_end(client_factory: Callable[..., TestClient], channel: str) -> None:
    agent = FakeAgent()
    client = client_factory(agent=agent)
    with BaselineSender(channel):
        wait_until(lambda: (st := client.get("/api/stats").json()) is not None and not st["learning"], 5.0)
        resp = client.post("/api/simulate/dos?duration=0.5")
        assert resp.status_code == 202
        body = resp.json()
        assert body["attack_type"] == "dos" and body["duration_s"] == 0.5 and body["channel"] == channel
        assert client.post("/api/simulate/spoof").status_code == 409  # one at a time
        wait_until(lambda: any(i["status"] == "diagnosed" for i in client.get("/api/incidents").json()), 10.0)
    types = {i["alert"]["alert_type"] for i in client.get("/api/incidents").json()}
    assert {"unknown_id", "rate_spike"} & types
    wait_until(lambda: client.get("/api/health").json()["simulation_running"] is None, 5.0)


def test_simulate_validation_and_disable_switch(client_factory: Callable[..., TestClient]) -> None:
    client = client_factory()
    assert client.post("/api/simulate/teleport").status_code == 422
    assert client.post("/api/simulate/dos?duration=-1").status_code == 422
    disabled = client_factory(settings=api_settings(simulation_enabled=False))
    assert disabled.post("/api/simulate/dos").status_code == 403


# --------------------------------------------------------------------------------------
# Discord alerts
# --------------------------------------------------------------------------------------


def incident_with(alert: AlertEvent, severity: Severity = Severity.HIGH) -> IncidentRecord:
    return IncidentRecord(
        alert=alert,
        last_alert_at=alert.detected_at,
        status=IncidentStatus.DIAGNOSED,
        diagnosis=make_diagnosis(alert, severity),
    )


def test_embed_colors_and_content(spoof_alert: AlertEvent, bus_off_alert: AlertEvent) -> None:
    red = build_embed_payload(incident_with(spoof_alert))["embeds"][0]
    assert red["color"] == COLOR_RED and red["title"] == "SECURITY INTRUSION (spoofing) on 0x200"
    assert red["description"] == "fake diagnosis of impossible_signal"
    assert {f["name"] for f in red["fields"]} >= {
        "Severity",
        "Confidence",
        "Affected ECUs",
        "Recommended action",
    }
    amber = build_embed_payload(incident_with(bus_off_alert))["embeds"][0]
    assert amber["color"] == COLOR_AMBER and amber["title"].startswith("HARDWARE BUS FAULT on 0x200")

    inconclusive = incident_with(spoof_alert)
    assert inconclusive.diagnosis is not None
    report = inconclusive.diagnosis.report.model_copy(update={"classification": Classification.INCONCLUSIVE})
    diag = inconclusive.diagnosis.model_copy(update={"report": report})
    grey = build_embed_payload(inconclusive.model_copy(update={"diagnosis": diag}))["embeds"][0]
    assert grey["color"] == COLOR_GREY


def test_notifier_posts_and_never_raises(spoof_alert: AlertEvent) -> None:
    requests: list[httpx.Request] = []
    codes = iter([204, 500])

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(next(codes))

    async def scenario() -> list[bool]:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        notifier = DiscordNotifier("https://discord.test/api/webhooks/1/x", client=client)
        results = [await notifier.notify(incident_with(spoof_alert)) for _ in range(2)]

        def boom(_: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down")

        failing = DiscordNotifier(
            "https://discord.test/x", client=httpx.AsyncClient(transport=httpx.MockTransport(boom))
        )
        results.append(await failing.notify(incident_with(spoof_alert)))
        low = await notifier.notify(incident_with(spoof_alert, Severity.LOW))  # below HIGH threshold
        results.append(low)
        await client.aclose()
        return results

    assert asyncio.run(scenario()) == [True, False, False, False]
    assert len(requests) == 2 and requests[0].url.path == "/api/webhooks/1/x"
    assert b'"color":15022389' in requests[0].content  # COLOR_RED


def test_notifier_is_noop_without_webhook_url(spoof_alert: AlertEvent) -> None:
    notifier = DiscordNotifier("")
    assert not notifier.enabled
    assert asyncio.run(notifier.notify(incident_with(spoof_alert))) is False


def test_pipeline_sends_discord_alert_and_marks_incident(
    client_factory: Callable[..., TestClient], bus_off_alert: AlertEvent
) -> None:
    posted: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        posted.append(json.loads(request.content))
        return httpx.Response(204)

    notifier = DiscordNotifier(
        "https://discord.test/hook", client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    client = client_factory(notifier=notifier)
    client.portal.call(services(client).ingest_alert, bus_off_alert)  # type: ignore[union-attr]
    wait_until(lambda: client.get("/api/incidents").json()[0]["notified"] is True)
    assert len(posted) == 1 and posted[0]["embeds"][0]["color"] == COLOR_AMBER


# --------------------------------------------------------------------------------------
# Units: incident store, traffic meter
# --------------------------------------------------------------------------------------


def test_incident_store_eviction_and_order(spoof_alert: AlertEvent) -> None:
    store = IncidentStore(maxlen=3, merge_window_s=0.0)
    ids = []
    for i in range(5):
        alert = spoof_alert.model_copy(
            update={"alert_id": str(i), "detected_at": spoof_alert.detected_at + i}
        )
        ids.append(store.add_alert(alert)[0].incident_id)
    assert len(store) == 3
    assert [i.incident_id for i in store.recent()] == ids[:1:-1]
    assert store.get(ids[0]) is None


def test_traffic_meter_fps_and_load() -> None:
    meter = TrafficMeter(bitrate=500_000)
    meter.sample()
    frame = can.Message(arbitration_id=0x100, data=bytes(8), is_extended_id=False)
    for _ in range(100):
        meter.observe(frame)
    time.sleep(0.1)
    sample = meter.sample()
    assert 500 < sample.fps <= 1000 and sample.active_ids == 1 and sample.total_frames == 100
    # 100 frames * ~123 bits in ~0.1 s at 500 kbit/s ~= 25 %
    assert 15 < sample.bus_load_pct < 30


def test_knowledge_base_init_retries_until_ollama_is_ready(
    client_factory: Callable[..., TestClient], monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Models are pulled after `docker compose up`: KB init must keep retrying, not give up."""
    import ai_agent.rag_store as rag_store
    from ai_agent.config import AgentSettings

    attempts: list[int] = []

    class FakeStore:
        def count(self) -> int:
            return 7

    def flaky_init(_settings: object) -> tuple[FakeStore, Any]:
        attempts.append(1)
        if len(attempts) < 3:
            raise ConnectionError("model 'nomic-embed-text' not found")
        return FakeStore(), rag_store.IngestReport(added=7, updated=0, unchanged=0, removed=0)

    monkeypatch.setattr(rag_store, "init_knowledge_base", flaky_init)
    client = client_factory(
        agent=None,
        settings=api_settings(kb_retry_s=0.05),
        agent_settings=AgentSettings(chroma_persist_dir=tmp_path / "chroma"),
    )
    wait_until(lambda: client.get("/api/health").json()["knowledge_base_ready"] is True, 5.0)
    body = client.get("/api/health").json()
    assert len(attempts) == 3 and body["knowledge_base_error"] is None
