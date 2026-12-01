"""Unit tests for the simulator and Fast-Path IDS.

No real SocketCAN or root needed: detectors are driven with synthetic timestamps, and the
end-to-end listener test uses python-can's ``interface="virtual"`` bus.
"""

from __future__ import annotations

import asyncio
import itertools
import os
import random
import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

import can
import pytest
from cantools.database.can import Database
from pydantic import ValidationError

from api.schemas import AlertEvent, AlertType, CanFrame, Severity
from ids_engine.buffer import FrameRingBuffer
from ids_engine.config import IDSSettings
from ids_engine.detectors import Detection, DetectorConfig, FastPathIDS
from ids_engine.listener import IDSListener
from simulator import inject_attacks as ia
from simulator.replay import BaselineTraffic, SuppressionControl, load_dbc, replay

EPOCH = 1_700_000_000.0
TICK_S = 0.02


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def db() -> Database:
    return load_dbc()


def baseline_frames(db: Database, duration: float, seed: int = 1) -> list[tuple[float, can.Message]]:
    return list(BaselineTraffic(db, seed=seed).frames(duration=duration, epoch=EPOCH))


def at(offset: float, schedule: Iterable[tuple[float, can.Message]]) -> list[tuple[float, can.Message]]:
    """Shift an attack schedule to start ``offset`` seconds into the capture."""
    out = []
    for off, frame in schedule:
        frame.timestamp = EPOCH + offset + off
        out.append((offset + off, frame))
    return out


def simulate(
    ids: FastPathIDS,
    *streams: list[tuple[float, can.Message]],
    drop: tuple[int, float, float] | None = None,
    end: float | None = None,
) -> list[Detection]:
    """Merge streams by time, feed frames to ``ids`` and run housekeeping every 20 ms.

    ``drop=(can_id, start, stop)`` removes that ID's frames in the interval (node dropout).
    """
    merged = sorted((f for s in streams for f in s), key=lambda x: x[0])
    detections: list[Detection] = []
    clock = 0.0
    for t, frame in merged:
        if drop and frame.arbitration_id == drop[0] and drop[1] <= t < drop[2]:
            continue
        while clock + TICK_S <= t:
            clock += TICK_S
            detections += ids.tick(EPOCH + clock)
        detections += ids.process(frame)
    while end is not None and clock + TICK_S <= end:
        clock += TICK_S
        detections += ids.tick(EPOCH + clock)
    return detections


def types(detections: list[Detection]) -> Counter[AlertType]:
    return Counter(d.alert_type for d in detections)


def frame(can_id: int, data: bytes, ts: float, dlc: int | None = None) -> can.Message:
    return can.Message(
        timestamp=ts,
        arbitration_id=can_id,
        is_extended_id=False,
        data=data,
        dlc=len(data) if dlc is None else dlc,
    )


# --------------------------------------------------------------------------------------
# DBC + simulator
# --------------------------------------------------------------------------------------


def test_dbc_defines_four_synthetic_messages(db: Database) -> None:
    by_id = {m.frame_id: m for m in db.messages}
    assert {k: (m.name, m.cycle_time) for k, m in by_id.items()} == {
        0x100: ("EngineData", 20),
        0x200: ("WheelSpeeds", 20),
        0x300: ("SteeringAngle", 50),
        0x400: ("BCM_Status", 100),
    }
    assert [s.name for s in by_id[0x100].signals] == ["RPM", "CoolantTemp", "ThrottlePos"]
    assert [s.name for s in by_id[0x200].signals] == ["FL", "FR", "RL", "RR"]
    assert [s.name for s in by_id[0x300].signals] == ["Angle", "Torque", "AliveCounter"]
    assert [s.name for s in by_id[0x400].signals] == ["Gear", "DoorStatus", "Heartbeat"]


def test_baseline_traffic_rates_smoothness_and_counters(db: Database) -> None:
    frames = baseline_frames(db, duration=2.0)
    counts = Counter(f.arbitration_id for _, f in frames)
    assert counts == {0x100: 100, 0x200: 100, 0x300: 40, 0x400: 20}
    assert [t for t, _ in frames] == sorted(t for t, _ in frames)

    wheel = db.get_message_by_frame_id(0x200)
    speeds = [wheel.decode(f.data)["FL"] for _, f in frames if f.arbitration_id == 0x200]
    assert all(15 < s < 80 for s in speeds)
    assert max(abs(a - b) for a, b in itertools.pairwise(speeds)) < 0.5  # smooth

    steer = db.get_message_by_frame_id(0x300)
    alive = [steer.decode(f.data)["AliveCounter"] for _, f in frames if f.arbitration_id == 0x300]
    assert alive[:17] == [*range(16), 0]


def test_suppression_control_file(tmp_path: Path) -> None:
    path = tmp_path / "ctl.json"
    ctl = SuppressionControl(path, poll_s=0.0)
    assert not ctl.is_suppressed(0x400, now=100.0)
    SuppressionControl.write(path, [0x400], until=200.0)
    assert ctl.is_suppressed(0x400, now=150.0)
    assert not ctl.is_suppressed(0x100, now=150.0)
    assert not ctl.is_suppressed(0x400, now=250.0)  # expired


def test_replay_sends_on_virtual_bus(db: Database) -> None:
    channel = f"test-{uuid.uuid4().hex}"
    with (
        can.Bus(interface="virtual", channel=channel) as tx,
        can.Bus(interface="virtual", channel=channel) as rx,
    ):
        sent = asyncio.run(replay(tx, BaselineTraffic(db), duration=0.1))
        received = []
        while (msg := rx.recv(timeout=0)) is not None:
            received.append(msg)
    assert sent == len(received) == 13  # 5 + 5 + 2 + 1 frames in the first 100 ms
    assert {m.arbitration_id for m in received} == {0x100, 0x200, 0x300, 0x400}


def test_attack_generators(db: Database) -> None:
    dos = list(ia.dos_frames())
    assert len(dos) == 3000 and dos[1][0] == pytest.approx(0.001) and dos[-1][0] < 3.0
    assert {f.arbitration_id for _, f in dos} == {0x000}

    fuzz = list(ia.fuzz_frames(rng=random.Random(0)))
    assert all(0x500 <= f.arbitration_id <= 0x7FF and f.dlc == len(f.data) <= 8 for _, f in fuzz)
    assert len({f.arbitration_id for _, f in fuzz}) > 100

    spoof = list(ia.spoof_frames(db))
    decoded = db.get_message_by_frame_id(0x200).decode(spoof[0][1].data)
    assert spoof[0][1].dlc == 8 and decoded == {"FL": 180.0, "FR": 180.0, "RL": 180.0, "RR": 180.0}

    faults = list(ia.bus_fault_frames(rng=random.Random(0)))
    assert faults and all(f.is_error_frame and f.arbitration_id & ia.CAN_ERR_BUSERROR for _, f in faults)


# --------------------------------------------------------------------------------------
# Ring buffer + config
# --------------------------------------------------------------------------------------


def test_ring_buffer_keeps_last_100_frames() -> None:
    buf = FrameRingBuffer()
    for i in range(250):
        assert buf.append(frame(0x100, bytes([i % 256]), ts=float(i))) == i + 1
    assert buf.capacity == 100 and len(buf) == 100 and buf.seq == 250
    snap = buf.snapshot()
    assert snap[0].timestamp == 150.0 and snap[-1].timestamp == 249.0
    assert [f.timestamp for f in buf.last(3)] == [247.0, 248.0, 249.0]
    assert buf.last(0) == [] and len(buf.last(1000)) == 100


def test_ring_buffer_is_thread_safe() -> None:
    buf = FrameRingBuffer(100)
    msg = frame(0x100, b"\x00", ts=0.0)

    def worker() -> None:
        for _ in range(5000):
            buf.append(msg)
            buf.last(10)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert buf.seq == 20000 and len(buf) == 100


def test_settings_reject_buffer_smaller_than_context() -> None:
    with pytest.raises(ValidationError):
        IDSSettings(ids_frame_buffer_size=50, ids_context_frames=50)


# --------------------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_no_false_positives_on_clean_baseline(db: Database, seed: int) -> None:
    ids = FastPathIDS(db)
    dets = simulate(ids, baseline_frames(db, duration=25.0, seed=seed))
    assert dets == []
    assert ids.baseline is not None and ids.window.fitted
    assert ids.baseline.periods_s[0x100] == pytest.approx(0.02)
    assert ids.baseline.periods_s[0x400] == pytest.approx(0.1)


def test_silent_during_learning_phase(db: Database) -> None:
    ids = FastPathIDS(db)
    weird = at(1.0, [(0.0, frame(0x7AB, b"\xde\xad", ts=0.0))])
    assert simulate(ids, baseline_frames(db, duration=4.5), weird) == []
    assert ids.learning


def test_unknown_id(db: Database) -> None:
    ids = FastPathIDS(db)
    dets = simulate(ids, baseline_frames(db, 8.0), at(6.0, [(0.0, frame(0x123, b"\x01\x02", ts=0.0))]))
    assert types(dets) == {AlertType.UNKNOWN_ID: 1}
    assert dets[0].can_id == 0x123 and dets[0].severity is Severity.MEDIUM


def test_dos_flood_detected(db: Database) -> None:
    ids = FastPathIDS(db)
    dets = simulate(ids, baseline_frames(db, 12.0), at(6.0, ia.dos_frames()))
    c = types(dets)
    assert c[AlertType.UNKNOWN_ID] >= 1 and c[AlertType.RATE_SPIKE] >= 1
    assert c[AlertType.ML_WINDOW_ANOMALY] >= 1
    bus = next(d for d in dets if d.alert_type is AlertType.RATE_SPIKE)
    assert bus.details["scope"] == "bus" and float(bus.details["ratio"]) > 2.5  # type: ignore[arg-type]
    # Cooldown coalesces the flood: 3000 frames -> a handful of alerts.
    assert len(dets) < 20
    assert any(int(d.details["suppressed_since_last"]) > 100 for d in dets)  # type: ignore[arg-type]


def test_fuzzing_detected(db: Database) -> None:
    ids = FastPathIDS(db)
    dets = simulate(ids, baseline_frames(db, 12.0), at(6.0, ia.fuzz_frames(rng=random.Random(3))))
    unknown = [d for d in dets if d.alert_type is AlertType.UNKNOWN_ID]
    assert unknown and all(0x500 <= (d.can_id or 0) <= 0x7FF for d in unknown)


def test_spoofed_wheel_speed_detected(db: Database) -> None:
    ids = FastPathIDS(db)
    dets = simulate(ids, baseline_frames(db, 12.0), at(6.0, ia.spoof_frames(db)))
    impossible = [d for d in dets if d.alert_type is AlertType.IMPOSSIBLE_SIGNAL]
    assert impossible and all(d.can_id == 0x200 for d in impossible)
    assert "FL:impossible_delta" in impossible[0].details["violations"]  # type: ignore[operator]
    assert 180.0 in (impossible[0].details["FL"], impossible[0].details["FL_prev"])
    id_rate = [d for d in dets if d.alert_type is AlertType.RATE_SPIKE and d.details["scope"] == "id"]
    assert id_rate and id_rate[0].can_id == 0x200
    assert AlertType.UNKNOWN_ID not in types(dets)


def test_dlc_mismatch_detected(db: Database) -> None:
    ids = FastPathIDS(db)
    bad = at(6.0, [(0.0, frame(0x100, b"\x00\x10\x50", ts=0.0))])
    dets = simulate(ids, baseline_frames(db, 8.0), bad)
    assert types(dets) == {AlertType.DLC_MISMATCH: 1}
    assert dets[0].details["expected_dlc"] == 8 and dets[0].details["dlc"] == 3


def test_broken_alive_counter_detected(db: Database) -> None:
    ids = FastPathIDS(db)
    frames = baseline_frames(db, 8.0)
    steer = db.get_message_by_frame_id(0x300)
    # Replace one genuine 0x300 frame with a copy whose counter skips ahead.
    idx = next(i for i, (t, f) in enumerate(frames) if t >= 6.0 and f.arbitration_id == 0x300)
    t, orig = frames[idx]
    sig = steer.decode(orig.data)
    sig["AliveCounter"] = (int(sig["AliveCounter"]) + 5) % 16
    frames[idx] = (t, frame(0x300, steer.encode(sig), ts=orig.timestamp))
    dets = simulate(ids, frames)
    # Jump into the forged value and back out of it -> 2 violations, coalesced by the cooldown.
    assert [d.alert_type for d in dets] == [AlertType.IMPOSSIBLE_SIGNAL]
    assert "AliveCounter:counter_jump" in dets[0].details["violations"]  # type: ignore[operator]
    assert (
        ids.admit(Detection(AlertType.IMPOSSIBLE_SIGNAL, Severity.HIGH, "x", EPOCH + 20, 0x300)).details[
            "suppressed_since_last"
        ]
        == 1
    )  # type: ignore[union-attr]


def test_out_of_range_signal_detected(db: Database) -> None:
    ids = FastPathIDS(db)
    # Raw 0x7FFF * 0.01 = 327.67 mph > DBC max 300 for the FL wheel.
    raw = (0x7FFF).to_bytes(2, "little") + bytes(6)
    dets = simulate(ids, baseline_frames(db, 8.0), at(6.0, [(0.0, frame(0x200, raw, ts=0.0))]))
    first = next(d for d in dets if d.alert_type is AlertType.IMPOSSIBLE_SIGNAL)
    assert "FL:out_of_range" in first.details["violations"]  # type: ignore[operator]


def test_bus_fault_missing_heartbeat_and_error_frames(db: Database) -> None:
    ids = FastPathIDS(db)
    dets = simulate(
        ids,
        baseline_frames(db, 12.0),
        at(6.0, ia.bus_fault_frames(rng=random.Random(5))),
        drop=(0x400, 6.0, 10.0),
    )
    c = types(dets)
    assert c[AlertType.MISSING_PERIODIC] == 1  # once per outage, not once per tick
    assert c[AlertType.ERROR_FRAME] >= 1
    missing = next(d for d in dets if d.alert_type is AlertType.MISSING_PERIODIC)
    assert missing.can_id == 0x400 and float(missing.details["silent_ms"]) >= 300  # type: ignore[arg-type]
    err = next(d for d in dets if d.alert_type is AlertType.ERROR_FRAME)
    assert "bus_error" in err.details["error_class"]  # type: ignore[operator]
    # Heartbeat counter jump on resume is explained by the gap -> not an "impossible signal".
    assert AlertType.IMPOSSIBLE_SIGNAL not in c
    # Attack-only detectors stay quiet for a physical fault.
    assert AlertType.UNKNOWN_ID not in c and AlertType.RATE_SPIKE not in c


# --------------------------------------------------------------------------------------
# Listener (context window, back-pressure, virtual bus end-to-end, latency budget)
# --------------------------------------------------------------------------------------


def fast_settings(**overrides: object) -> IDSSettings:
    values: dict[str, object] = {"ids_baseline_seconds": 2.0, **overrides}
    return IDSSettings(**values)  # type: ignore[arg-type]


def test_alert_carries_plus_minus_50_frame_context(db: Database) -> None:
    listener = IDSListener(fast_settings(), ids=FastPathIDS(db, DetectorConfig(baseline_seconds=2.0)))
    frames = baseline_frames(db, 5.0)
    trigger = frame(0x5A5, b"\xaa", ts=EPOCH + 3.0)
    stream = sorted([*frames, (3.0, trigger)], key=lambda x: x[0])
    trigger_index = next(i for i, (_, f) in enumerate(stream) if f is trigger)
    for _, f in stream:
        listener.handle_frame(f)

    assert listener.alerts.qsize() == 1
    alert = listener.alerts.get_nowait()
    assert isinstance(alert, AlertEvent) and alert.alert_type is AlertType.UNKNOWN_ID
    assert alert.context_complete
    assert alert.trigger_frame == CanFrame(
        timestamp=trigger.timestamp, arbitration_id=0x5A5, dlc=1, data="aa"
    )
    assert len(alert.context_before) == 50 and len(alert.context_after) == 50
    assert alert.context_before[-1].timestamp == stream[trigger_index - 1][1].timestamp
    assert alert.context_after[0].timestamp == stream[trigger_index + 1][1].timestamp
    AlertEvent.model_validate_json(alert.model_dump_json())  # round-trips


def test_pending_alert_times_out_with_partial_context(db: Database) -> None:
    listener = IDSListener(
        fast_settings(ids_context_timeout_s=0.01), ids=FastPathIDS(db, DetectorConfig(baseline_seconds=2.0))
    )
    for _, f in baseline_frames(db, 3.0):
        listener.handle_frame(f)
    listener.handle_frame(frame(0x6FF, b"", ts=EPOCH + 3.0))
    for _, f in baseline_frames(db, 0.05)[:5]:  # only 5 frames arrive afterwards
        f.timestamp += 3.01
        listener.handle_frame(f)
    assert listener.alerts.empty()
    time.sleep(0.02)
    asyncio.run(listener.housekeeping_once(now=EPOCH + 3.06))
    alert = listener.alerts.get_nowait()
    assert not alert.context_complete and len(alert.context_after) == 5


def test_full_alert_queue_drops_instead_of_blocking(db: Database) -> None:
    listener = IDSListener(
        fast_settings(ids_event_queue_maxsize=1, ids_context_frames=0),
        ids=FastPathIDS(db, DetectorConfig(baseline_seconds=2.0, cooldown_s=0.0)),
    )
    for _, f in baseline_frames(db, 3.0):
        listener.handle_frame(f)
    for i in range(5):
        listener.handle_frame(frame(0x600 + i, b"", ts=EPOCH + 3.0 + i * 0.001))
    assert listener.alerts.qsize() == 1
    assert listener.stats.alerts_emitted == 1 and listener.stats.alerts_dropped == 4


def test_listener_end_to_end_on_virtual_bus(db: Database) -> None:
    channel = f"test-{uuid.uuid4().hex}"

    async def scenario() -> AlertEvent:
        settings = fast_settings(
            can_interface="virtual", can_channel=channel, ids_baseline_seconds=0.6, ids_context_frames=10
        )
        ids = FastPathIDS(db, DetectorConfig(baseline_seconds=0.6))
        with (
            can.Bus(interface="virtual", channel=channel) as rx_bus,
            can.Bus(interface="virtual", channel=channel) as tx_bus,
        ):
            listener = IDSListener(settings, ids=ids, bus=rx_bus)
            task = asyncio.create_task(listener.run())
            background = asyncio.create_task(replay(tx_bus, BaselineTraffic(db), duration=3.0))
            await asyncio.sleep(1.0)  # past the 0.6 s baseline
            assert not ids.learning
            tx_bus.send(can.Message(arbitration_id=0x0, data=bytes(8), is_extended_id=False))
            alert = await asyncio.wait_for(listener.alerts.get(), timeout=3.0)
            background.cancel()
            task.cancel()
            for t in (background, task):
                try:
                    await t
                except asyncio.CancelledError:
                    pass
            return alert

    alert = asyncio.run(scenario())
    assert alert.alert_type is AlertType.UNKNOWN_ID and alert.can_id == 0x000
    assert len(alert.context_before) == 10 and len(alert.context_after) == 10
    assert alert.context_complete


def test_fast_path_latency_budget(db: Database) -> None:
    """CLAUDE.md: per-frame processing (buffer + all detectors + alert bookkeeping) < 1 ms."""
    listener = IDSListener(fast_settings(), ids=FastPathIDS(db, DetectorConfig(baseline_seconds=2.0)))
    frames = sorted(
        [*baseline_frames(db, 10.0), *at(4.0, ia.dos_frames()), *at(7.5, ia.spoof_frames(db, duration=1.0))],
        key=lambda x: x[0],
    )
    samples: list[int] = []
    for _, f in frames:
        t0 = time.perf_counter_ns()
        listener.handle_frame(f)
        samples.append(time.perf_counter_ns() - t0)
    samples.sort()
    p99_ms = samples[int(len(samples) * 0.99)] / 1e6
    mean_ms = sum(samples) / len(samples) / 1e6
    print(
        f"\nframes={len(samples)} mean={mean_ms * 1000:.1f}us p99={p99_ms * 1000:.1f}us "
        f"max={samples[-1] / 1000:.1f}us"
    )
    assert mean_ms < 1.0 and p99_ms < 1.0


# --------------------------------------------------------------------------------------
# Integration (real vcan0) - skipped by default
# --------------------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.skipif(not os.path.exists("/sys/class/net/vcan0"), reason="vcan0 not available")
def test_socketcan_vcan0_roundtrip() -> None:
    with can.Bus(interface="socketcan", channel="vcan0", receive_own_messages=True) as bus:
        bus.send(can.Message(arbitration_id=0x100, data=bytes(8), is_extended_id=False))
        msg = bus.recv(timeout=1.0)
    assert msg is not None and msg.arbitration_id == 0x100


def test_detection_schema_validation() -> None:
    with pytest.raises(ValidationError):
        CanFrame(timestamp=0.0, arbitration_id=0x100, dlc=1, data="xyz")
    with pytest.raises(ValidationError):
        AlertEvent(detected_at=0.0, alert_type="nope", severity=Severity.LOW, message="x")  # type: ignore[arg-type]


def test_heartbeat_check_deferred_while_frames_are_queued(db: Database) -> None:
    """A delayed loop must drain queued frames before judging heartbeats against wall-clock time."""
    listener = IDSListener(fast_settings(), ids=FastPathIDS(db, DetectorConfig(baseline_seconds=2.0)))
    frames = baseline_frames(db, 4.0)
    for _, f in frames:
        listener.handle_frame(f)
    late = EPOCH + 4.5  # 500 ms after the last processed frame: every ID looks "missing"

    async def scenario() -> list[AlertType]:
        reader = can.AsyncBufferedReader()
        listener._reader = reader
        reader.on_message_received(frame(0x100, bytes(8), ts=EPOCH + 4.49))  # backlog pending
        await listener.housekeeping_once(now=late)
        assert listener.timeout_checks_deferred == 1 and listener.stats.alerts_detected == 0
        await reader.get_message()  # drained
        await listener.housekeeping_once(now=late)
        return [p.detection.alert_type for p in listener._pending]

    assert set(asyncio.run(scenario())) == {AlertType.MISSING_PERIODIC}
