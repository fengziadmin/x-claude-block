"""Small shared helpers: paths, atomic JSON writes, formatting."""

from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime
from typing import Any, Dict, Optional


def now() -> float:
    return time.time()


def iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def age(ts: Optional[float], at: Optional[float] = None) -> Optional[float]:
    if ts is None:
        return None
    return round((at if at is not None else now()) - ts, 1)


def home_dir() -> str:
    return os.path.expanduser(os.environ.get("CLAUDELOCK_HOME", "~/.claudelock"))


def config_path() -> str:
    return os.path.join(home_dir(), "config.json")


def ensure_home() -> str:
    path = home_dir()
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def ensure_dir(path: str) -> str:
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def atomic_write(path: str, data: str, mode: int = 0o600) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    ensure_dir(directory)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_json(path: str, payload: Any, mode: int = 0o600) -> None:
    atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n", mode)


def read_json(path: str, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def human_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm%02ds" % (seconds // 60, seconds % 60)
    return "%dh%02dm" % (seconds // 3600, (seconds % 3600) // 60)


def short_ts(ts: Optional[float]) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def truncate(text: Optional[str], limit: int = 160) -> Optional[str]:
    if text is None:
        return None
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def mask(value: str, keep: int = 4) -> str:
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "…" + value[-2:]


def percentile(values: list, pct: float) -> Optional[float]:
    """Tiny helper used by the demo/dashboard for probe latency (no numpy)."""
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]
