from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from .protocol import MAX_JOB_PAYLOAD_BYTES
from .security import redact_secrets, safe_relative_path, stable_fingerprint

ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}
ALLOWED_CATEGORIES = {"security", "logic", "performance", "architecture", "quality", "data_integrity"}


def build_jobs(
    files: list,
    audit_id: str,
    model: str,
    static_findings: list[dict],
    chunk_lines: int = 180,
    max_chunk_chars: int = 12_000,
    context_files: int = 2,
) -> list[dict]:
    if chunk_lines < 1 or max_chunk_chars < 256 or not 0 <= context_files <= 10:
        raise ValueError("chunk_lines debe ser positivo, max_chunk_chars >= 256 y context_files entre 0 y 10")
    jobs: list[dict] = []
    findings_by_file: dict[str, list[dict]] = {}
    for finding in static_findings:
        findings_by_file.setdefault(finding["file"], []).append(finding)

    for item in files:
        lines = item.content.splitlines()
        chunks: list[tuple[int, int, str]] = []
        start_idx = 0
        while start_idx < len(lines):
            # Las líneas minificadas pueden ser enormes. Se dividen por columnas
            # sin descartarlas; todos los segmentos mantienen el mismo número de línea.
            if len(lines[start_idx]) > max_chunk_chars:
                long_line = lines[start_idx]
                for column in range(0, len(long_line), max_chunk_chars):
                    chunks.append((start_idx + 1, start_idx + 1,
                                   long_line[column:column + max_chunk_chars]))
                start_idx += 1
                continue
            end_idx = start_idx
            accumulated = 0
            while end_idx < len(lines) and end_idx - start_idx < chunk_lines:
                next_length = len(lines[end_idx]) + (1 if end_idx > start_idx else 0)
                if end_idx > start_idx and accumulated + next_length > max_chunk_chars:
                    break
                accumulated += next_length
                end_idx += 1
            chunk_text = "\n".join(lines[start_idx:end_idx])
            chunks.append((start_idx + 1, end_idx, chunk_text))
            start_idx = end_idx

        siblings = [
            other for other in files
            if other.relative_path != item.relative_path
            and Path(other.relative_path).parent == Path(item.relative_path).parent
        ][:context_files]

        for chunk_index, (line_start, line_end, code) in enumerate(chunks):
            contextual = []
            for sibling in siblings:
                snippet = "\n".join(sibling.content.splitlines()[:35])[:1600]
                contextual.append({
                    "path": sibling.relative_path,
                    "language": sibling.language,
                    "code": redact_secrets(snippet),
                })
            attached_static = [
                f for f in findings_by_file.get(item.relative_path, [])
                if line_start <= f["line_start"] <= line_end
            ]
            payload = {
                "target_file": item.relative_path,
                "language": item.language,
                "line_start": line_start,
                "line_end": line_end,
                "code": redact_secrets(code),
                "context_files": contextual,
                "static_findings": attached_static,
                "file_sha256": item.sha256,
                "chunk_index": chunk_index,
            }
            payload_size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            if payload_size > MAX_JOB_PAYLOAD_BYTES:
                raise ValueError(f"El paquete de {item.relative_path} supera el límite de transporte")
            identity = f"{audit_id}|{item.relative_path}|{item.sha256}|{chunk_index}|{line_start}|{line_end}"
            job_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
            jobs.append({
                "id": job_id,
                "audit_id": audit_id,
                "file_path": item.relative_path,
                "language": item.language,
                "job_type": "code_audit",
                "model": model,
                "payload": payload,
            })
    return jobs


def normalize_findings(raw_findings: Any, job: dict) -> list[dict]:
    if not isinstance(raw_findings, list):
        raise ValueError("El campo findings debe ser una lista")
    payload = job["payload"]
    target_file = safe_relative_path(payload["target_file"])
    code = payload["code"]
    chunk_start = int(payload["line_start"])
    chunk_end = int(payload["line_end"])
    code_lines = code.splitlines()
    normalized: list[dict] = []

    for raw in raw_findings[:100]:
        if not isinstance(raw, dict):
            continue
        title = redact_secrets(str(raw.get("title", "")).strip())[:200]
        description = redact_secrets(str(raw.get("description", "")).strip())[:2000]
        if not title or not description:
            continue
        if "line_start" not in raw or "line_end" not in raw:
            continue
        try:
            line_start = int(raw["line_start"])
            line_end = int(raw["line_end"])
        except (TypeError, ValueError):
            continue
        # La IA solo puede crear hallazgos sobre el archivo y fragmento asignados.
        if line_start < chunk_start or line_start > chunk_end:
            continue
        line_end = max(line_start, min(line_end, chunk_end))
        file_value = str(raw.get("file") or target_file).replace("\\", "/")
        try:
            file_value = safe_relative_path(file_value)
        except ValueError:
            continue
        if file_value != target_file:
            continue

        severity = str(raw.get("severity", "medium")).lower()
        if severity not in ALLOWED_SEVERITIES:
            severity = "medium"
        category = str(raw.get("category", "quality")).lower()
        if category not in ALLOWED_CATEGORIES:
            category = "quality"
        evidence = redact_secrets(str(raw.get("evidence", "")).strip())[:1000]
        # La cita debe aparecer en las líneas declaradas, no solo en otra parte
        # del fragmento, para evitar confirmar evidencia mal ubicada.
        line_index_start = line_start - chunk_start
        line_index_end = max(line_index_start, line_end - chunk_start)
        cited_lines = "\n".join(code_lines[line_index_start:line_index_end + 1]) if 0 <= line_index_start < len(code_lines) else ""
        evidence_matched = bool(evidence and evidence in cited_lines)
        try:
            confidence = float(raw.get("confidence", 0.5))
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))
        if not evidence_matched:
            confidence = min(confidence, 0.5)
        recommendation = redact_secrets(str(raw.get("recommendation", "")).strip())[:2000]
        finding = {
            "rule_id": str(raw.get("rule_id", "LLM-REVIEW"))[:80],
            "source": "llm",
            "severity": severity,
            "category": category,
            "title": title,
            "file": target_file,
            "line_start": line_start,
            "line_end": line_end,
            "description": description,
            "evidence": evidence,
            "recommendation": recommendation,
            "confidence": confidence,
            "verification": "evidence_matched" if evidence_matched else "needs_review",
        }
        finding["fingerprint"] = stable_fingerprint(
            target_file, category, title, line_start, evidence or description[:120]
        )
        normalized.append(finding)
    return normalized


def deduplicate_findings(findings: list[dict]) -> list[dict]:
    unique: dict[str, dict] = {}
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for original in findings:
        finding = dict(original)
        evidence = " ".join(str(finding.get("evidence", "")).lower().split())[:500]
        if evidence:
            material = "|".join((
                str(finding.get("file", "")).lower(),
                str(finding.get("category", "quality")).lower(),
                str(finding.get("line_start", 0)),
                evidence,
            ))
            key = hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:24]
        else:
            key = finding.get("fingerprint") or stable_fingerprint(
                finding.get("file", ""), finding.get("category", "quality"),
                finding.get("title", ""), int(finding.get("line_start", 0)), "",
            )
        finding["fingerprint"] = key
        previous = unique.get(key)
        if previous is None:
            unique[key] = finding
            continue

        sources = set(previous.get("sources", [previous.get("source", "unknown")]))
        sources.add(finding.get("source", "unknown"))
        previous["sources"] = sorted(sources)
        previous["source"] = "combined" if len(sources) > 1 else next(iter(sources))
        previous["rule_ids"] = sorted(set(
            previous.get("rule_ids", [previous.get("rule_id", "")])
            + [finding.get("rule_id", "")]
        ) - {""})
        if severity_rank.get(finding.get("severity"), 5) < severity_rank.get(previous.get("severity"), 5):
            previous["severity"] = finding["severity"]
        if finding.get("confidence", 0) > previous.get("confidence", 0):
            previous["confidence"] = finding["confidence"]
        if finding.get("verification") == "evidence_matched":
            previous["verification"] = "evidence_matched"
        # La explicación generada por IA suele aportar más contexto que el
        # título de una regla; se conserva junto con la referencia estática.
        if finding.get("source") == "llm":
            for field in ("title", "description", "recommendation"):
                if finding.get(field):
                    previous[field] = finding[field]
            previous["llm_review"] = {
                "title": finding.get("title"),
                "description": finding.get("description"),
                "recommendation": finding.get("recommendation"),
            }
    return sorted(unique.values(), key=lambda f: (
        severity_rank.get(f.get("severity"), 5),
        f.get("file", ""), int(f.get("line_start", 0))
    ))
