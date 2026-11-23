from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _markdown_report(data: dict[str, Any]) -> str:
    findings = data.get("findings", [])
    counts = Counter(item.get("severity", "info") for item in findings)
    lines = [
        f"# Auditoría de código: {data['project']['name']}",
        "",
        f"- **ID:** `{data['audit_id']}`",
        f"- **Fecha:** {data['finished_at']}",
        f"- **Commit:** `{data['project'].get('commit_hash') or 'no disponible'}`",
        f"- **Archivos analizados:** {data['summary']['files_analyzed']}",
        f"- **Trabajos completados:** {data['summary']['jobs_completed']}/{data['summary']['jobs_total']}",
        "",
        "## Resumen",
        "",
    ]
    lines.extend([f"- **{severity.capitalize()}:** {counts.get(severity, 0)}" for severity in SEVERITY_ORDER])
    lines += ["", "> Los hallazgos de IA y reglas estáticas son indicios que requieren revisión. `evidence_matched` indica que la cita aparece en el fragmento, no que la vulnerabilidad esté confirmada.", ""]
    if not findings:
        lines += ["No se han registrado hallazgos.", ""]
    for index, finding in enumerate(findings, start=1):
        lines += [
            f"## {index}. [{finding.get('severity', 'info').upper()}] {finding.get('title', 'Hallazgo')}",
            "",
            f"- **Archivo:** `{finding.get('file')}`",
            f"- **Líneas:** {finding.get('line_start')}-{finding.get('line_end')}",
            f"- **Categoría:** `{finding.get('category')}`",
            f"- **Origen:** `{finding.get('source')}`",
            f"- **Confianza estimada:** {finding.get('confidence', 0):.2f}",
            f"- **Verificación:** `{finding.get('verification', 'needs_review')}`",
            "",
            finding.get("description", ""),
            "",
        ]
        if finding.get("evidence"):
            lines += ["**Evidencia:**", "", "```text", finding["evidence"], "```", ""]
        if finding.get("recommendation"):
            lines += ["**Recomendación:**", "", finding["recommendation"], ""]
    errors = data.get("errors", [])
    if errors:
        lines += ["## Trabajos con errores", ""]
        for item in errors:
            lines.append(f"- `{item.get('file_path', 'desconocido')}` — {item.get('error', 'error sin detalle')}")
        lines.append("")
    lines += ["---", "", "Generado por Code Audit Cluster. La revisión automática no sustituye una auditoría de seguridad manual.", ""]
    return "\n".join(lines)


def write_report(output_dir: Path, data: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "report.json"
    markdown_path = output_dir / "report.md"
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    markdown_path.write_text(_markdown_report(data), encoding="utf-8")
    return json_path, markdown_path


def build_report_data(
    audit_id: str,
    project_name: str,
    commit_hash: str | None,
    root: Path,
    started_at: str,
    files_analyzed: int,
    jobs_total: int,
    jobs_completed: int,
    findings: list[dict],
    errors: list[dict],
    skipped: list[dict],
) -> dict[str, Any]:
    counts = Counter(item.get("severity", "info") for item in findings)
    return {
        "schema_version": 1,
        "audit_id": audit_id,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": {"name": project_name, "commit_hash": commit_hash, "root": str(root)},
        "summary": {
            "files_analyzed": files_analyzed,
            "jobs_total": jobs_total,
            "jobs_completed": jobs_completed,
            "jobs_failed": len(errors),
            "findings_total": len(findings),
            "by_severity": {severity: counts.get(severity, 0) for severity in SEVERITY_ORDER},
        },
        "findings": findings,
        "errors": errors,
        "skipped_files": skipped,
    }
