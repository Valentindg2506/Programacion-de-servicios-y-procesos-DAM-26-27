from __future__ import annotations

import os
import secrets
from pathlib import Path


def load_env_file(path: Path | None = None) -> None:
    """Carga un .env sencillo sin sobrescribir variables del entorno."""
    candidates = [path] if path else [Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"]
    for candidate in candidates:
        if candidate is None or not candidate.is_file():
            continue
        try:
            lines = candidate.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if value.startswith(("\"", "'")) and value.endswith(("\"", "'")) and len(value) >= 2:
                value = value[1:-1]
            if key and key not in os.environ:
                os.environ[key] = value


def get_token(name: str) -> str:
    value = os.getenv(name, "").strip()
    if len(value) < 24 or value.startswith("REEMPLAZAR_"):
        raise RuntimeError(
            f"{name} no está configurado o es demasiado corto. "
            "Copia .env.example a .env y genera un token aleatorio de al menos 24 caracteres."
        )
    return value


def random_token() -> str:
    return secrets.token_urlsafe(36)


def env_int(name: str, default: int, minimum: int = 1, maximum: int = 1_000_000) -> int:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} debe ser un número entero") from exc
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} debe estar entre {minimum} y {maximum}")
    return value
