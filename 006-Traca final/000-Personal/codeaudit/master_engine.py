from __future__ import annotations

import argparse
import asyncio
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import websockets

from .audit import build_jobs, deduplicate_findings, normalize_findings
from .config import get_token, load_env_file
from .protocol import MAX_JOBS_PER_ENQUEUE, decode, encode
from .report import build_report_data, write_report
from .scanner import scan_project
from .static_analysis import analyze_project


class MasterState:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS audits(
            id TEXT PRIMARY KEY, project_name TEXT NOT NULL, root TEXT NOT NULL,
            commit_hash TEXT, started_at TEXT NOT NULL, files_total INTEGER NOT NULL,
            metadata_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'created'
        );
        CREATE TABLE IF NOT EXISTS jobs(
            id TEXT PRIMARY KEY, audit_id TEXT NOT NULL, file_path TEXT NOT NULL,
            payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
            result_json TEXT, error TEXT,
            FOREIGN KEY(audit_id) REFERENCES audits(id)
        );
        CREATE INDEX IF NOT EXISTS idx_master_jobs_audit ON jobs(audit_id,status);
        """)
        self.db.commit()

    def create_audit(self, audit_id: str, project_name: str, root: Path, commit_hash: str | None,
                     started_at: str, files_total: int, metadata: dict, jobs: list[dict]) -> None:
        self.db.execute(
            "INSERT INTO audits(id,project_name,root,commit_hash,started_at,files_total,metadata_json,status) "
            "VALUES(?,?,?,?,?,?,?,'created')",
            (audit_id, project_name, str(root), commit_hash, started_at, files_total,
             json.dumps(metadata, ensure_ascii=False)),
        )
        for job in jobs:
            self.db.execute(
                "INSERT INTO jobs(id,audit_id,file_path,payload_json,status) VALUES(?,?,?,?, 'queued')",
                (job["id"], audit_id, job["file_path"], json.dumps(job, ensure_ascii=False)),
            )
        self.db.commit()

    def get_audit(self, audit_id: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM audits WHERE id=?", (audit_id,)).fetchone()
        if not row:
            raise ValueError(f"No existe la auditoría {audit_id} en la base local")
        return row

    def get_jobs(self, audit_id: str, unfinished_only: bool = False) -> list[dict]:
        query = "SELECT payload_json FROM jobs WHERE audit_id=?"
        if unfinished_only:
            query += " AND status NOT IN ('done','failed')"
        query += " ORDER BY rowid"
        return [json.loads(row["payload_json"]) for row in self.db.execute(query, (audit_id,)).fetchall()]

    def save_result(self, job_id: str, findings: list[dict]) -> None:
        self.db.execute(
            "UPDATE jobs SET status='done',result_json=?,error=NULL WHERE id=?",
            (json.dumps(findings, ensure_ascii=False), job_id),
        )
        self.db.commit()

    def save_failure(self, job_id: str, error: str) -> None:
        self.db.execute("UPDATE jobs SET status='failed',error=? WHERE id=?", (error[:1000], job_id))
        self.db.commit()

    def progress(self, audit_id: str) -> dict[str, int]:
        rows = self.db.execute(
            "SELECT status,COUNT(*) AS n FROM jobs WHERE audit_id=? GROUP BY status", (audit_id,)
        ).fetchall()
        result = {row["status"]: row["n"] for row in rows}
        result["total"] = sum(result.values())
        return result

    def get_job(self, job_id: str) -> dict | None:
        row = self.db.execute("SELECT payload_json FROM jobs WHERE id=?", (job_id,)).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def collect_report_data(self, audit_id: str) -> tuple[sqlite3.Row, list[dict], list[dict], list[dict]]:
        audit = self.get_audit(audit_id)
        metadata = json.loads(audit["metadata_json"])
        findings = list(metadata.get("static_findings", []))
        errors = []
        rows = self.db.execute("SELECT * FROM jobs WHERE audit_id=? ORDER BY rowid", (audit_id,)).fetchall()
        completed = 0
        for row in rows:
            if row["status"] == "done":
                completed += 1
                if row["result_json"]:
                    findings.extend(json.loads(row["result_json"]))
            elif row["status"] == "failed":
                errors.append({"file_path": row["file_path"], "error": row["error"] or "Trabajo fallido"})
        return audit, deduplicate_findings(findings), errors, metadata.get("skipped", [])

    def close(self) -> None:
        self.db.close()


async def send_jobs(ws: Any, audit_id: str, jobs: list[dict], batch_size: int) -> None:
    batch: list[dict] = []
    for job in jobs:
        candidate = batch + [job]
        message = encode({"type": "enqueue", "audit_id": audit_id, "jobs": candidate})
        if batch and (len(candidate) > batch_size or len(message.encode("utf-8")) > 1_800_000):
            await ws.send(encode({"type": "enqueue", "audit_id": audit_id, "jobs": batch}))
            batch = [job]
            message = encode({"type": "enqueue", "audit_id": audit_id, "jobs": batch})
        else:
            batch = candidate
        if len(message.encode("utf-8")) > 1_800_000:
            raise ValueError(f"El trabajo {job.get('id')} excede el límite de un mensaje WebSocket")
    if batch:
        await ws.send(encode({"type": "enqueue", "audit_id": audit_id, "jobs": batch}))


async def execute_audit(args: argparse.Namespace, state: MasterState, audit: sqlite3.Row,
                        all_jobs: list[dict], unfinished_jobs: list[dict]) -> None:
    token = get_token("MASTER_TOKEN")
    server = args.server or os.getenv("CODEAUDIT_SERVER", "ws://127.0.0.1:8765")
    audit_id = audit["id"]
    audit_started = time.monotonic()
    total = len(all_jobs)

    while True:
        progress = state.progress(audit_id)
        terminal = progress.get("done", 0) + progress.get("failed", 0)
        if terminal >= total:
            break
        if time.monotonic() - audit_started > args.audit_timeout:
            raise TimeoutError(f"La auditoría superó el límite de {args.audit_timeout} segundos")
        try:
            async with websockets.connect(
                server, max_size=2_000_000, ping_interval=20, ping_timeout=40,
                close_timeout=10,
            ) as ws:
                await ws.send(encode({"role": "master", "token": token, "name": "code-audit-master"}))
                registered = decode(await asyncio.wait_for(ws.recv(), timeout=10))
                if registered.get("type") != "registered":
                    raise RuntimeError("El Broker rechazó el Master")
                await ws.send(encode({
                    "type": "audit_start", "audit_id": audit_id,
                    "project_name": audit["project_name"], "commit_hash": audit["commit_hash"],
                    "files_total": audit["files_total"],
                }))
                await send_jobs(ws, audit_id, state.get_jobs(audit_id, unfinished_only=True), args.batch)
                await ws.send(encode({"type": "audit_status", "audit_id": audit_id}))
                last_status = time.monotonic()
                print(f"Broker conectado. Trabajos pendientes: {len(state.get_jobs(audit_id, unfinished_only=True))}", flush=True)

                while True:
                    progress = state.progress(audit_id)
                    terminal = progress.get("done", 0) + progress.get("failed", 0)
                    if terminal >= total:
                        break
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=5)
                        message = decode(raw)
                    except asyncio.TimeoutError:
                        await ws.send(encode({"type": "audit_status", "audit_id": audit_id}))
                        await ws.send(encode({"type": "replay_results"}))
                        if time.monotonic() - last_status >= 15:
                            progress = state.progress(audit_id)
                            print(
                                f"Progreso: {progress.get('done', 0)}/{total} completados | "
                                f"{progress.get('failed', 0)} fallidos | "
                                f"{progress.get('queued', 0) + progress.get('running', 0)} pendientes/en curso",
                                flush=True,
                            )
                            last_status = time.monotonic()
                        continue

                    kind = message.get("type")
                    if kind == "result":
                        job_id = message.get("id")
                        job = state.get_job(job_id) if isinstance(job_id, str) else None
                        if job:
                            try:
                                findings = normalize_findings(message.get("findings", []), job)
                            except ValueError as exc:
                                findings = []
                                print(f"Respuesta inválida en {job['file_path']}: {exc}", flush=True)
                            # Commit local antes del ACK: ante una caída, no se pierde el resultado.
                            state.save_result(job_id, findings)
                            await ws.send(encode({"type": "ack", "id": job_id}))
                            progress = state.progress(audit_id)
                            done = progress.get("done", 0)
                            if done % 5 == 0 or done == total:
                                print(f"Completados: {done}/{total}", flush=True)
                        else:
                            await ws.send(encode({"type": "ack", "id": job_id}))

                    elif kind == "job_failed":
                        job_id = message.get("id")
                        if isinstance(job_id, str):
                            state.save_failure(job_id, str(message.get("error", "Trabajo fallido")))
                            await ws.send(encode({"type": "ack", "id": job_id}))
                            print(f"Trabajo agotó reintentos: {message.get('file_path')} — {message.get('error')}", flush=True)

                    elif kind == "audit_status":
                        counts = message.get("counts", {})
                        if isinstance(counts, dict) and counts.get("total", 0) > 0:
                            print(
                                f"Broker: {counts.get('done', 0)} completados, "
                                f"{counts.get('running', 0)} en curso, {counts.get('queued', 0)} en cola, "
                                f"{counts.get('failed', 0)} fallidos", flush=True,
                            )
                    elif kind in {"registered", "audit_started", "enqueued", "stats"}:
                        pass
                break

        except asyncio.CancelledError:
            raise
        except (OSError, websockets.exceptions.ConnectionClosed, asyncio.TimeoutError, RuntimeError) as exc:
            print(f"Conexión con Broker interrumpida: {exc}. Reconectando en 5 s.", flush=True)
            await asyncio.sleep(5)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Master del Code Audit Cluster")
    parser.add_argument("--project", type=Path, help="Carpeta del proyecto a auditar")
    parser.add_argument("--resume", help="Reanudar una auditoría existente por su ID")
    parser.add_argument("--server", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--output", type=Path, default=Path("codeaudit-reports"))
    parser.add_argument("--state-db", type=Path, default=None)
    parser.add_argument("--max-file-bytes", type=int, default=512_000)
    parser.add_argument("--max-files", type=int, default=20_000)
    parser.add_argument("--chunk-lines", type=int, default=180)
    parser.add_argument("--max-chunk-chars", type=int, default=12_000)
    parser.add_argument("--context-files", type=int, default=2)
    parser.add_argument("--batch", type=int, default=10)
    parser.add_argument("--audit-timeout", type=int, default=28_800)
    return parser


def create_new_audit(args: argparse.Namespace, state: MasterState) -> tuple[sqlite3.Row, list[dict], str]:
    if not args.project:
        raise ValueError("Debes indicar --project o --resume")
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    model = args.model or os.getenv("CODEAUDIT_MODEL", "gemma3:4b")
    scan = scan_project(args.project, args.max_file_bytes, args.max_files)
    if not scan.files:
        raise ValueError("No se encontraron archivos de código compatibles para analizar")
    static_findings = analyze_project(scan.files)
    audit_id = str(uuid.uuid4())
    jobs = build_jobs(
        scan.files, audit_id, model, static_findings,
        chunk_lines=args.chunk_lines, max_chunk_chars=args.max_chunk_chars,
        context_files=args.context_files,
    )
    metadata = {
        "static_findings": static_findings,
        "skipped": scan.skipped,
        "model": model,
        "file_count": len(scan.files),
    }
    state.create_audit(
        audit_id, scan.root.name, scan.root, scan.commit_hash, started_at,
        len(scan.files), metadata, jobs,
    )
    return state.get_audit(audit_id), jobs, started_at


async def async_main(args: argparse.Namespace) -> None:
    load_env_file()
    if args.batch < 1 or args.batch > MAX_JOBS_PER_ENQUEUE:
        raise ValueError(f"--batch debe estar entre 1 y {MAX_JOBS_PER_ENQUEUE}")
    if args.audit_timeout < 1 or args.max_file_bytes < 1 or args.max_files < 1:
        raise ValueError("audit-timeout, max-file-bytes y max-files deben ser positivos")
    if args.chunk_lines < 1 or args.max_chunk_chars < 256 or not 0 <= args.context_files <= 10:
        raise ValueError("chunk-lines debe ser positivo, max-chunk-chars >= 256 y context-files entre 0 y 10")
    if args.resume and args.project:
        raise ValueError("Usa --resume o --project, no ambos")
    if args.resume:
        state_path = args.state_db or Path(".codeaudit/state.sqlite3")
    else:
        if not args.project:
            raise ValueError("Debes indicar --project")
        root = args.project.expanduser().resolve(strict=True)
        state_path = args.state_db or (root / ".codeaudit" / "state.sqlite3")
    state = MasterState(state_path)
    try:
        if args.resume:
            audit = state.get_audit(args.resume)
            all_jobs = state.get_jobs(args.resume)
            started_at = audit["started_at"]
            print(f"Reanudando auditoría {args.resume}", flush=True)
        else:
            audit, all_jobs, started_at = create_new_audit(args, state)
            print(
                f"Auditoría creada: {audit['id']} | proyecto={audit['project_name']} | "
                f"archivos={audit['files_total']} | trabajos={len(all_jobs)}", flush=True,
            )
        if not all_jobs:
            print("No hay trabajos pendientes; generando informe.", flush=True)
        else:
            await execute_audit(args, state, audit, all_jobs, state.get_jobs(audit["id"], unfinished_only=True))

        progress = state.progress(audit["id"])
        audit_row, findings, errors, skipped = state.collect_report_data(audit["id"])
        report_data = build_report_data(
            audit_id=audit["id"], project_name=audit_row["project_name"],
            commit_hash=audit_row["commit_hash"], root=Path(audit_row["root"]),
            started_at=started_at, files_analyzed=audit_row["files_total"],
            jobs_total=progress.get("total", 0), jobs_completed=progress.get("done", 0),
            findings=findings, errors=errors, skipped=skipped,
        )
        output_dir = args.output / audit["id"]
        json_path, markdown_path = write_report(output_dir, report_data)
        print("\nAUDITORÍA FINALIZADA", flush=True)
        print(f"Hallazgos: {len(findings)} | Fallos de trabajos: {len(errors)}", flush=True)
        print(f"Informe Markdown: {markdown_path.resolve()}", flush=True)
        print(f"Informe JSON: {json_path.resolve()}", flush=True)
    finally:
        state.close()


def main() -> None:
    args = build_parser().parse_args()
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("Master detenido. Puedes reanudar la auditoría con --resume ID.")
    except Exception as exc:
        raise SystemExit(f"Error: {exc}") from exc


if __name__ == "__main__":
    main()
