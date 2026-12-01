"""Synthetic CAN traffic simulator and attack/fault injector."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DBC_PATH = REPO_ROOT / "data" / "sample.dbc"
