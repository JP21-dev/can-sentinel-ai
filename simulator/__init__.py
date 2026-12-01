"""Synthetic CAN traffic simulator and attack/fault injector."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DBC_PATH = REPO_ROOT / "data" / "sample.dbc"


def bus_unavailable_hint(interface: str, channel: str, exc: BaseException) -> str:
    """Actionable message for the most common first-run failure (no vcan0 / no SocketCAN)."""
    return (
        f"Cannot open CAN bus {interface}:{channel} ({type(exc).__name__}: {exc}). "
        f"Create it on the Linux host first: sudo ./simulator/setup_vcan.sh {channel}"
    )
