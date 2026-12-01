"""Continuously broadcast realistic, smoothly changing baseline traffic onto a CAN bus.

Traffic matches ``data/sample.dbc``: every message is sent at its ``GenMsgCycleTime``
with physically plausible, continuous signal values (a deterministic function of time
built from low-frequency sinusoids, so replays are reproducible for a given ``--seed``).

Usage::

    python -m simulator.replay                      # socketcan / vcan0, runs forever
    python -m simulator.replay --duration 30 --seed 7

The replay honours a small JSON control file (see :class:`SuppressionControl`) so that
``inject_attacks.py bus_fault`` can make a node "drop off" the bus (e.g. 0x400 heartbeats).
"""

from __future__ import annotations

import argparse
import asyncio
import heapq
import json
import logging
import math
import os
import random
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import can
import cantools
from cantools.database.can import Database, Message

from simulator import DEFAULT_DBC_PATH, bus_unavailable_hint

log = logging.getLogger("simulator.replay")

DEFAULT_CONTROL_FILE = Path(os.environ.get("SIM_CONTROL_FILE", "/tmp/can-sentinel-sim-control.json"))

TWO_PI = 2.0 * math.pi


def load_dbc(path: Path | str = DEFAULT_DBC_PATH) -> Database:
    db = cantools.database.load_file(str(path))
    if not isinstance(db, Database):  # pragma: no cover - defensive
        raise TypeError(f"{path} is not a CAN database")
    return db


# --------------------------------------------------------------------------------------
# Vehicle model
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class VehicleState:
    speed_mph: float
    rpm: float
    coolant_c: float
    throttle_pct: float
    wheel_fl: float
    wheel_fr: float
    wheel_rl: float
    wheel_rr: float
    steer_deg: float
    steer_torque_nm: float
    gear: int
    door_status: int


class VehicleModel:
    """Deterministic, smooth vehicle signals as a function of time ``t`` (seconds)."""

    def __init__(self, seed: int = 0) -> None:
        rng = random.Random(seed)
        self._phase = [rng.uniform(0.0, TWO_PI) for _ in range(8)]

    def state(self, t: float) -> VehicleState:
        p = self._phase
        # Vehicle speed: 20..70 mph cruise profile (two slow sinusoids).
        w1, w2 = TWO_PI / 90.0, TWO_PI / 23.0
        speed = 45.0 + 20.0 * math.sin(w1 * t + p[0]) + 5.0 * math.sin(w2 * t + p[1])
        accel = 20.0 * w1 * math.cos(w1 * t + p[0]) + 5.0 * w2 * math.cos(w2 * t + p[1])

        throttle = _clip(18.0 + 0.25 * speed + 6.0 * accel, 0.0, 100.0)
        rpm = _clip(800.0 + 32.0 * speed + 40.0 * accel, 600.0, 7000.0)
        coolant = 90.0 - 65.0 * math.exp(-t / 120.0)  # warms up from 25 degC toward 90 degC

        # Steering: gentle lane-keeping plus slow curves.
        w3, w4 = TWO_PI / 17.0, TWO_PI / 5.3
        steer = 25.0 * math.sin(w3 * t + p[2]) + 8.0 * math.sin(w4 * t + p[3])
        steer_rate = 25.0 * w3 * math.cos(w3 * t + p[2]) + 8.0 * w4 * math.cos(w4 * t + p[3])
        torque = _clip(0.05 * steer + 0.1 * steer_rate, -20.0, 20.0)

        # Wheel speeds: inner/outer wheel differential while cornering + tiny smooth noise.
        k = 0.0008 * steer

        def noise(i: int) -> float:
            return 0.04 * math.sin(TWO_PI * (2.1 + 0.37 * i) * t + p[4 + i])

        return VehicleState(
            speed_mph=speed,
            rpm=rpm,
            coolant_c=coolant,
            throttle_pct=throttle,
            wheel_fl=speed * (1.0 + k) + noise(0),
            wheel_fr=speed * (1.0 - k) + noise(1),
            wheel_rl=speed * (1.0 + 0.8 * k) + noise(2),
            wheel_rr=speed * (1.0 - 0.8 * k) + noise(3),
            steer_deg=steer,
            steer_torque_nm=torque,
            gear=3,  # D
            door_status=0,  # all closed
        )


def _clip(value: float, lo: float, hi: float) -> float:
    return lo if value < lo else hi if value > hi else value


SignalBuilder = Callable[[VehicleState, int], dict[str, float | int]]

SIGNAL_BUILDERS: dict[str, SignalBuilder] = {
    "EngineData": lambda s, _c: {
        "RPM": s.rpm,
        "CoolantTemp": round(s.coolant_c),
        "ThrottlePos": s.throttle_pct,
    },
    "WheelSpeeds": lambda s, _c: {
        "FL": s.wheel_fl,
        "FR": s.wheel_fr,
        "RL": s.wheel_rl,
        "RR": s.wheel_rr,
    },
    "SteeringAngle": lambda s, c: {
        "Angle": s.steer_deg,
        "Torque": s.steer_torque_nm,
        "AliveCounter": c % 16,
    },
    "BCM_Status": lambda s, c: {
        "Gear": s.gear,
        "DoorStatus": s.door_status,
        "Heartbeat": c % 256,
    },
}


def encode_frame(msg_def: Message, signals: dict[str, float | int], timestamp: float = 0.0) -> can.Message:
    data = msg_def.encode(signals, scaling=True, strict=True)
    return can.Message(
        timestamp=timestamp,
        arbitration_id=msg_def.frame_id,
        is_extended_id=msg_def.is_extended_frame,
        dlc=msg_def.length,
        data=data,
    )


class BaselineTraffic:
    """Generates the time-ordered schedule of baseline frames for every DBC message."""

    def __init__(self, db: Database, seed: int = 0) -> None:
        self._db = db
        self._model = VehicleModel(seed)
        self._periodic: list[tuple[Message, float]] = []
        for msg_def in db.messages:
            if msg_def.name not in SIGNAL_BUILDERS:
                raise ValueError(f"No signal builder for DBC message {msg_def.name!r}")
            if not msg_def.cycle_time:
                raise ValueError(f"DBC message {msg_def.name!r} has no GenMsgCycleTime")
            self._periodic.append((msg_def, msg_def.cycle_time / 1000.0))

    @property
    def periods(self) -> dict[int, float]:
        return {m.frame_id: period for m, period in self._periodic}

    def frames(
        self, duration: float | None = None, epoch: float = 0.0
    ) -> Iterator[tuple[float, can.Message]]:
        """Yield ``(offset_seconds, frame)`` in send order.

        ``epoch`` is added to ``offset`` to produce the frame timestamp, which lets tests
        build synthetic captures with realistic absolute timestamps.
        """
        heap: list[tuple[float, int]] = [(0.0, i) for i in range(len(self._periodic))]
        heapq.heapify(heap)
        counters = [0] * len(self._periodic)
        while heap:
            due, idx = heapq.heappop(heap)
            if duration is not None and due >= duration:
                continue
            msg_def, period = self._periodic[idx]
            signals = SIGNAL_BUILDERS[msg_def.name](self._model.state(due), counters[idx])
            counters[idx] += 1
            yield due, encode_frame(msg_def, signals, timestamp=epoch + due)
            # Recompute from the counter to avoid floating-point drift.
            heapq.heappush(heap, (counters[idx] * period, idx))


# --------------------------------------------------------------------------------------
# Cross-process suppression control (used by inject_attacks.py bus_fault)
# --------------------------------------------------------------------------------------


class SuppressionControl:
    """Reads ``{"suppress": [can_ids], "until": epoch_seconds}`` from a JSON file.

    Checked at most every ``poll_s`` seconds so it is cheap to call per frame.
    """

    def __init__(self, path: Path = DEFAULT_CONTROL_FILE, poll_s: float = 0.05) -> None:
        self.path = path
        self._poll_s = poll_s
        self._next_poll = 0.0
        self._suppressed: frozenset[int] = frozenset()
        self._until = 0.0

    def is_suppressed(self, can_id: int, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        if now >= self._next_poll:
            self._next_poll = now + self._poll_s
            self._reload()
        return now < self._until and can_id in self._suppressed

    def _reload(self) -> None:
        try:
            payload = json.loads(self.path.read_text())
            self._suppressed = frozenset(int(x) for x in payload.get("suppress", []))
            self._until = float(payload.get("until", 0.0))
        except (FileNotFoundError, ValueError, TypeError, OSError):
            self._suppressed, self._until = frozenset(), 0.0

    @staticmethod
    def write(path: Path, can_ids: list[int], until: float) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"suppress": can_ids, "until": until}))
        tmp.replace(path)  # atomic on POSIX


# --------------------------------------------------------------------------------------
# Async replay loop
# --------------------------------------------------------------------------------------


async def replay(
    bus: can.BusABC,
    traffic: BaselineTraffic,
    *,
    duration: float | None = None,
    control: SuppressionControl | None = None,
) -> int:
    """Send baseline traffic in real time. Returns the number of frames sent."""
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    sent = suppressed = 0
    next_report = 5.0
    for due, frame in traffic.frames(duration=duration):
        delay = t0 + due - loop.time()
        if delay > 0:
            await asyncio.sleep(delay)
        if control is not None and control.is_suppressed(frame.arbitration_id):
            suppressed += 1
            continue
        frame.timestamp = time.time()
        try:
            bus.send(frame)
            sent += 1
        except can.CanError as exc:
            log.warning("send failed for 0x%03X: %s", frame.arbitration_id, exc)
        if due >= next_report:
            log.info("t=%.0fs sent=%d suppressed=%d", due, sent, suppressed)
            next_report += 5.0
    return sent


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--interface", default=os.environ.get("CAN_INTERFACE", "socketcan"))
    parser.add_argument("--channel", default=os.environ.get("CAN_CHANNEL", "vcan0"))
    parser.add_argument("--dbc", type=Path, default=Path(os.environ.get("DBC_PATH", DEFAULT_DBC_PATH)))
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--duration", type=float, default=None, help="Seconds (default: forever).")
    parser.add_argument("--control-file", type=Path, default=DEFAULT_CONTROL_FILE)
    return parser


async def _amain(args: argparse.Namespace) -> None:
    traffic = BaselineTraffic(load_dbc(args.dbc), seed=args.seed)
    with can.Bus(interface=args.interface, channel=args.channel) as bus:
        log.info(
            "Replaying baseline on %s:%s (periods: %s)",
            args.interface,
            args.channel,
            {hex(k): v for k, v in traffic.periods.items()},
        )
        sent = await replay(
            bus, traffic, duration=args.duration, control=SuppressionControl(args.control_file)
        )
        log.info("Done, %d frames sent.", sent)


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    args = build_arg_parser().parse_args(argv)
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        log.info("Stopped.")
    except (OSError, can.CanError) as exc:
        log.error(bus_unavailable_hint(args.interface, args.channel, exc))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
