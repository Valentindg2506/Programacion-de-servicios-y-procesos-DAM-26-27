from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .security import redact_secrets, stable_fingerprint


@dataclass(slots=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    languages: set[str] | None = None
    description: str = ""
    recommendation: str = ""


RULES: list[Rule] = [
    Rule("PY-EVAL", "security", "high", "Uso de eval()", re.compile(r"\beval\s*\("), {"python"}, "eval ejecuta expresiones dinámicas.", "Evitar eval o validar mediante una lista cerrada de operaciones."),
    Rule("PY-EXEC", "security", "high", "Uso de exec()", re.compile(r"\bexec\s*\("), {"python"}, "exec ejecuta código construido dinámicamente.", "Eliminar exec o aislar estrictamente el origen y el entorno."),
    Rule("PY-SHELL", "security", "high", "Subproceso con shell=True", re.compile(r"subprocess\.(?:run|Popen|call|check_output)\s*\([^\n]*shell\s*=\s*True"), {"python"}, "shell=True puede permitir inyección de comandos si intervienen datos externos.", "Usar argumentos en lista y shell=False."),
    Rule("PY-PICKLE", "security", "high", "Deserialización mediante pickle", re.compile(r"\bpickle\.(?:loads?|Unpickler)\b"), {"python"}, "pickle no es seguro con datos no confiables.", "No deserializar pickle de fuentes no confiables; preferir formatos seguros."),
    Rule("PY-YAML", "security", "medium", "yaml.load() sin loader visible", re.compile(r"\byaml\.load\s*\("), {"python"}, "yaml.load puede construir objetos según el loader utilizado.", "Utilizar yaml.safe_load para datos no confiables."),
    Rule("PY-SQL-FSTRING", "security", "high", "Posible SQL dinámico mediante f-string", re.compile(r"(?i)(?:execute|executemany)\s*\(\s*f[\"']\s*(?:select|insert|update|delete|drop)\b"), {"python"}, "La interpolación directa en SQL puede introducir inyección.", "Usar parámetros SQL en lugar de interpolación."),
    Rule("PHP-EVAL", "security", "high", "Uso de eval() en PHP", re.compile(r"\beval\s*\("), {"php"}, "eval ejecuta código dinámico.", "Eliminar eval y utilizar lógica explícita."),
    Rule("PHP-UNSERIALIZE", "security", "high", "Uso de unserialize()", re.compile(r"\bunserialize\s*\("), {"php"}, "unserialize puede provocar deserialización insegura.", "Evitar unserialize con datos no confiables; considerar JSON."),
    Rule("PHP-SHELL", "security", "high", "Ejecución de comandos del sistema", re.compile(r"\b(?:shell_exec|exec|system|passthru)\s*\("), {"php"}, "Las funciones de shell pueden permitir inyección de comandos.", "Evitar comandos del sistema o escapar y validar estrictamente los argumentos."),
    Rule("PHP-SQL-CONCAT", "security", "medium", "Posible SQL construido por concatenación", re.compile(r"(?i)(?:query|exec)\s*\([^\n]*(?:\.\s*\$|\$[A-Za-z_]\w*\s*\.)"), {"php"}, "La concatenación de variables en SQL puede permitir inyección.", "Usar consultas preparadas y parámetros enlazados."),
    Rule("JS-EVAL", "security", "high", "Uso de eval() en JavaScript", re.compile(r"\beval\s*\("), {"javascript", "typescript", "vue"}, "eval ejecuta código dinámico.", "Evitar eval y utilizar alternativas tipadas."),
    Rule("JS-INNERHTML", "security", "medium", "Asignación directa a innerHTML", re.compile(r"\.innerHTML\s*="), {"javascript", "typescript", "vue"}, "Asignar HTML no confiable puede provocar XSS.", "Usar textContent o sanitizar HTML con una biblioteca mantenida."),
    Rule("JS-FUNCTION", "security", "medium", "Constructor dinámico Function()", re.compile(r"\bnew\s+Function\s*\("), {"javascript", "typescript", "vue"}, "El constructor Function ejecuta código dinámico.", "Evitar la construcción dinámica de código."),
    Rule("JS-CHILD-EXEC", "security", "high", "Ejecución de comandos con child_process", re.compile(r"\b(?:exec|execSync)\s*\("), {"javascript", "typescript"}, "La ejecución de comandos puede permitir inyección si los argumentos son externos.", "Preferir execFile/spawn con argumentos separados y validar entradas."),
    Rule("GEN-SECRET", "security", "high", "Posible secreto incrustado en código", re.compile(r"(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|auth[_-]?token|token|client[_-]?secret|secret|password|passwd|credential)\b\s*[:=]\s*(?:(['\"])[^'\"\s]{8,}\1|[^\s,;#]{12,})"), None, "Se detecta una asignación con apariencia de credencial.", "Mover el secreto a un gestor de secretos o variable de entorno y rotarlo si es real."),
    Rule("GEN-TODO", "quality", "info", "Marcador TODO/FIXME", re.compile(r"\b(?:TODO|FIXME|XXX)\b"), None, "Hay una tarea pendiente anotada en el código.", "Revisar si el pendiente sigue siendo necesario y registrarlo en el gestor de tareas."),
]


def analyze_file(file_path: str, language: str, content: str) -> list[dict]:
    findings: list[dict] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        for rule in RULES:
            if rule.languages is not None and language not in rule.languages:
                continue
            if not rule.pattern.search(line):
                continue
            # No se incluye el literal que pudiera contener una credencial.
            evidence = redact_secrets(line.strip())
            if rule.rule_id == "GEN-SECRET":
                evidence = rule.pattern.sub("[ASIGNACION_SENSIBLE_REDACTADA]", evidence)
            finding = {
                "fingerprint": stable_fingerprint(file_path, rule.category, rule.title, line_number, rule.rule_id),
                "rule_id": rule.rule_id,
                "source": "static",
                "severity": rule.severity,
                "category": rule.category,
                "title": rule.title,
                "file": file_path,
                "line_start": line_number,
                "line_end": line_number,
                "description": rule.description,
                "evidence": evidence[:500],
                "recommendation": rule.recommendation,
                "confidence": 0.55,
                "verification": "needs_review",
            }
            findings.append(finding)
    return findings


def analyze_project(files: Iterable) -> list[dict]:
    findings: list[dict] = []
    for item in files:
        findings.extend(analyze_file(item.relative_path, item.language, item.content))
    return findings
