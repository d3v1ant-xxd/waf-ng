"""Append ECS events as JSON lines for a Wazuh agent (localfile, log_format json). Size-based rotation."""
import json
import logging
import os
import threading

MAX_BYTES = 50 * 1024 * 1024
KEEP = 3
_lock = threading.Lock()
log = logging.getLogger("eventlog")


def path() -> str:
    return os.environ.get("EVENT_LOG_PATH", "")


def _rotate(p: str) -> None:
    for i in range(KEEP - 1, 0, -1):
        if os.path.exists(f"{p}.{i}"):
            os.replace(f"{p}.{i}", f"{p}.{i + 1}")
    os.replace(p, f"{p}.1")


def write(ecs_event: dict) -> None:
    p = path()
    if not p:
        return
    line = json.dumps(ecs_event, default=str, separators=(",", ":")) + "\n"
    try:
        with _lock:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if os.path.exists(p) and os.path.getsize(p) > MAX_BYTES:
                _rotate(p)
            with open(p, "a", encoding="utf-8") as f:
                f.write(line)
    except OSError as exc:
        log.warning("event log write failed: %s", exc)


def status() -> dict:
    p = path()
    exists = bool(p) and os.path.exists(p)
    return {"enabled": bool(p), "path": p, "exists": exists, "size_bytes": os.path.getsize(p) if exists else 0}
