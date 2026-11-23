from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath

# Sustituye valores sensibles sin modificar el número de líneas. El proyecto
# original permanece local; al Broker y a Ollama solo viaja el texto saneado.
_SECRET_PATTERNS = [
    re.compile(r'(?i)(\b(?:api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|token|secret|password|passwd|credential|client[_-]?secret)\b\s*[:=]\s*)(["\'])(.{6,}?)(\2)'),
    re.compile(r'(?i)(\b(?:AKIA[0-9A-Z]{16})\b)'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b'),
    re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b'),
    re.compile(r'(?i)(\b(?:api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|token|secret|password|passwd|credential|client[_-]?secret)\b\s*[:=]\s*)(?!["\'])([^\s,;#]{8,})'),
    re.compile(r'(?i)(authorization\s*:\s*bearer\s+)([A-Za-z0-9._~-]{16,})'),
]


def redact_secrets(text: str) -> str:
    def replace_assignment(match: re.Match[str]) -> str:
        prefix, quote, _secret, closing = match.groups()
        return f"{prefix}{quote}[REDACTED]{closing}"

    result = _SECRET_PATTERNS[0].sub(replace_assignment, text)
    result = _SECRET_PATTERNS[1].sub("[REDACTED_AWS_KEY]", result)
    result = _SECRET_PATTERNS[2].sub(
        lambda match: "[REDACTED_PRIVATE_KEY]" + "\n" * match.group(0).count("\n"), result
    )
    result = _SECRET_PATTERNS[3].sub("[REDACTED_TOKEN]", result)
    result = _SECRET_PATTERNS[4].sub("[REDACTED_JWT]", result)
    result = _SECRET_PATTERNS[5].sub(lambda match: match.group(1) + "[REDACTED]", result)
    result = _SECRET_PATTERNS[6].sub(lambda match: match.group(1) + "[REDACTED]", result)
    return result


def is_sensitive_filename(name: str) -> bool:
    lower = name.lower()
    if lower in {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials", "secrets.json"}:
        return True
    if lower.endswith((".pem", ".key", ".p12", ".pfx", ".keystore")):
        return True
    if lower.startswith(".env."):
        return True
    return False


def safe_relative_path(value: str) -> str:
    """Normaliza rutas y rechaza rutas absolutas o traversal."""
    value = value.replace("\\", "/").strip()
    path = PurePosixPath(value)
    if (path.is_absolute() or not value or "\x00" in value
            or re.match(r"^[A-Za-z]:/", value)
            or any(part in ("..", "") for part in path.parts)):
        raise ValueError("Ruta de archivo no válida")
    return str(path)


def stable_fingerprint(file_path: str, category: str, title: str, line_start: int, evidence: str) -> str:
    normalized = " ".join((evidence or "").lower().split())[:500]
    material = "|".join((file_path.lower(), category.lower(), title.lower().strip(), str(line_start), normalized))
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:24]
