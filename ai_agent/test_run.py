"""Standalone end-to-end check of the Slow Path against a real local Ollama + ChromaDB.

Builds two mocked alerts by running the real Fast-Path IDS offline over synthetic traffic (so the
+/- 50 frame context windows are realistic), then diagnoses them through the LangGraph agent:

* ``spoof``   - forged 0x200 WheelSpeeds frames jumping to 180 mph while the genuine ABS keeps sending.
* ``bus_off`` - a burst of CAN error frames (stuff/bit errors, rising REC, error-passive warnings)
                after which the ABS node (0x200) goes bus-off and disappears.

Prerequisites::

    ollama serve
    ollama pull qwen2.5:7b && ollama pull nomic-embed-text

Usage::

    python -m ai_agent.test_run                 # both scenarios
    python -m ai_agent.test_run --scenario spoof --json
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from collections.abc import Iterator

import can

from ai_agent.config import AgentSettings
from ai_agent.graph import DiagnosticAgent
from ai_agent.rag_store import init_knowledge_base
from api.schemas import AlertEvent, AlertType, Diagnosis
from ids_engine.config import IDSSettings
from ids_engine.detectors import DetectorConfig, FastPathIDS
from ids_engine.listener import IDSListener
from simulator import inject_attacks as ia
from simulator.replay import BaselineTraffic, load_dbc

EPOCH = 1_700_000_000.0
TICK_S = 0.02
CAN_ERR_CRTL_RX_PASSIVE = 0x10

Schedule = list[tuple[float, can.Message]]


def _shift(offset: float, schedule: Iterator[tuple[float, can.Message]] | Schedule) -> Schedule:
    out: Schedule = []
    for off, frame in schedule:
        frame.timestamp = EPOCH + offset + off
        out.append((offset + off, frame))
    return out


async def run_fast_path(frames: Schedule, *, drop: tuple[int, float] | None = None) -> list[AlertEvent]:
    """Feed a synthetic capture through the real Fast Path (offline, synthetic clock)."""
    db = load_dbc()
    settings = IDSSettings(ids_isoforest_enabled=False, ids_event_queue_maxsize=1024)
    listener = IDSListener(settings, ids=FastPathIDS(db, DetectorConfig(isoforest_enabled=False)))
    clock = 0.0
    for t, frame in sorted(frames, key=lambda x: x[0]):
        if drop is not None and frame.arbitration_id == drop[0] and t >= drop[1]:
            continue
        while clock + TICK_S <= t:
            clock += TICK_S
            await listener.housekeeping_once(now=EPOCH + clock)
        listener.handle_frame(frame)
    alerts: list[AlertEvent] = []
    while not listener.alerts.empty():
        alerts.append(listener.alerts.get_nowait())
    return alerts


def _first(alerts: list[AlertEvent], alert_type: AlertType) -> AlertEvent:
    for a in alerts:
        if a.alert_type is alert_type:
            return a
    raise RuntimeError(
        f"Fast Path produced no {alert_type.value} alert (got {[a.alert_type for a in alerts]})"
    )


async def build_spoof_alert() -> AlertEvent:
    db = load_dbc()
    frames = list(BaselineTraffic(db, seed=1).frames(duration=8.0, epoch=EPOCH))
    frames += _shift(6.0, ia.spoof_frames(db, duration=1.0))
    return _first(await run_fast_path(frames), AlertType.IMPOSSIBLE_SIGNAL)


def _bus_off_error_frames(start: float = 6.0, duration: float = 0.3) -> Schedule:
    """Error frames every 10 ms with the receive error counter climbing into error-passive."""
    out: Schedule = []
    n = round(duration / 0.01)
    for i in range(n):
        data = bytearray(ia.CAN_ERR_DLC)
        if i % 3 == 2:
            err_id = ia.CAN_ERR_CRTL | ia.CAN_ERR_BUSERROR
            data[1] = CAN_ERR_CRTL_RX_PASSIVE if i > n // 2 else ia.CAN_ERR_CRTL_RX_WARNING
        else:
            err_id = ia.CAN_ERR_PROT | ia.CAN_ERR_BUSERROR
            data[2] = ia.CAN_ERR_PROT_STUFF if i % 2 else ia.CAN_ERR_PROT_BIT
        data[7] = min(255, 40 + i * 4)  # REC ramps 40 -> ~156
        msg = can.Message(arbitration_id=err_id, is_extended_id=False, is_error_frame=True, dlc=8, data=data)
        out.append((i * 0.01, msg))
    return _shift(start, out)


async def build_bus_off_alert() -> AlertEvent:
    db = load_dbc()
    frames = list(BaselineTraffic(db, seed=2).frames(duration=8.0, epoch=EPOCH))
    frames += _bus_off_error_frames(start=6.0)
    alerts = await run_fast_path(frames, drop=(0x200, 6.15))
    return _first(alerts, AlertType.MISSING_PERIODIC)


SCENARIOS = {"spoof": build_spoof_alert, "bus_off": build_bus_off_alert}
EXPECTED = {"spoof": "SECURITY_INTRUSION", "bus_off": "HARDWARE_BUS_FAULT"}


def check_ollama(settings: AgentSettings) -> list[str]:
    """Return a list of problems (empty if Ollama is reachable and both models are pulled)."""
    import ollama

    try:
        listing = ollama.Client(host=settings.ollama_base_url).list()
    except Exception as exc:  # noqa: BLE001
        return [f"Ollama not reachable at {settings.ollama_base_url} ({exc}). Start it with `ollama serve`."]
    names = {m.model or "" for m in listing.models}
    problems = []
    for wanted in (settings.ollama_chat_model, settings.ollama_embed_model):
        tag = wanted if ":" in wanted else f"{wanted}:latest"
        if wanted not in names and tag not in names:
            problems.append(f"Model {wanted!r} not pulled. Run `ollama pull {wanted}`.")
    return problems


def _print_diagnosis(name: str, d: Diagnosis) -> None:
    r = d.report
    ok = "PASS" if r.classification.value == EXPECTED[name] else "CHECK"
    print(
        f"\n=== {name}: {r.classification.value} / {r.attack_vector.value} "
        f"(expected {EXPECTED[name]}) [{ok}] ==="
    )
    print(
        f"alert:       {d.alert_type.value} on "
        f"{f'0x{d.can_id:03X}' if d.can_id is not None else 'bus'} - {d.alert_message}"
    )
    print(
        f"severity:    {r.severity.value}   confidence: {r.confidence:.2f}   latency: {d.latency_ms:.0f} ms"
    )
    print(f"affected:    {', '.join(r.affected_ecus) or '-'}")
    print(f"root cause:  {r.root_cause}")
    print(f"action:      {r.recommended_action}")
    print("sources:     " + "; ".join(f"{s.source} > {s.heading} ({s.score:.2f})" for s in d.sources))
    if d.fallback or d.errors:
        print(f"fallback:    {d.fallback}  errors: {d.errors}")


async def _amain(args: argparse.Namespace) -> int:
    settings = AgentSettings()
    problems = check_ollama(settings)
    if problems:
        for p in problems:
            print(f"ERROR: {p}", file=sys.stderr)
        return 2

    t0 = time.perf_counter()
    store, report = init_knowledge_base(settings)
    print(
        f"Knowledge base: {store.count()} chunks in {settings.chroma_persist_dir} "
        f"(embedded {report.embedded}, unchanged {report.unchanged}, removed {report.removed}) "
        f"in {time.perf_counter() - t0:.1f}s"
    )

    agent = DiagnosticAgent(settings, store=store)
    names = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    exit_code = 0
    for name in names:
        alert = await SCENARIOS[name]()
        if args.show_evidence:
            print(f"\n--- {name} evidence ---")
        diagnosis = await agent.diagnose(alert)
        if args.show_evidence:
            print(diagnosis.evidence_summary)
        if args.json:
            print(diagnosis.model_dump_json(indent=2))
        else:
            _print_diagnosis(name, diagnosis)
        if diagnosis.fallback:
            exit_code = 1
    return exit_code


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="End-to-end Slow-Path check (Ollama + ChromaDB).")
    parser.add_argument("--scenario", choices=["all", *SCENARIOS], default="all")
    parser.add_argument("--json", action="store_true", help="Print full Diagnosis JSON.")
    parser.add_argument(
        "--show-evidence", action="store_true", help="Print the decoded evidence sent to the LLM."
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    sys.exit(asyncio.run(_amain(args)))


if __name__ == "__main__":
    main()
