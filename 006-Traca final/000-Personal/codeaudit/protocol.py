from __future__ import annotations

import json
from typing import Any

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 2_000_000
MAX_JOB_PAYLOAD_BYTES = 1_200_000
MAX_JOBS_PER_ENQUEUE = 20


def encode(message: dict[str, Any]) -> str:
    message.setdefault("protocol_version", PROTOCOL_VERSION)
    return json.dumps(message, ensure_ascii=False, separators=(",", ":"))


def decode(raw: str | bytes) -> dict[str, Any]:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("El mensaje debe ser un objeto JSON")
    version = value.get("protocol_version", PROTOCOL_VERSION)
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Versión de protocolo no compatible: {version}")
    return value


def require_string(data: dict[str, Any], key: str, max_length: int = 4096) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ValueError(f"Campo {key} no válido")
    return value.strip()
