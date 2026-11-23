from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import websockets

from .config import get_token, load_env_file
from .protocol import MAX_JOB_PAYLOAD_BYTES, MAX_JOBS_PER_ENQUEUE, decode, encode, require_string
from .security import safe_relative_path


DASHBOARD = r'''<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Code Audit Cluster</title><style>
:root{color-scheme:dark;--bg:#10151e;--panel:#192230;--muted:#9aa9bb;--text:#edf3fa;--line:#2b394b;--accent:#69a9ed}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px system-ui,sans-serif}main{max-width:1200px;margin:0 auto;padding:28px 18px}
header{display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap;margin-bottom:24px}h1{font-size:24px;margin:0}p{color:var(--muted)}button{background:var(--accent);border:0;border-radius:8px;padding:9px 13px;font-weight:650;cursor:pointer;color:#07111d}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}.card,section{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:17px}.label{color:var(--muted);font-size:13px}.number{font-size:30px;font-weight:750;margin-top:5px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:18px}@media(max-width:760px){.grid{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;margin-top:12px}th,td{padding:10px 8px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}th{color:var(--muted);font-weight:600}.pill{background:#26364a;color:#cce2fa;border-radius:100px;padding:3px 8px;font-size:12px}.status{color:#8ed5ac}.error{color:#ff9999;white-space:pre-wrap}
</style></head><body><main><header><div><h1>Code Audit Cluster</h1><p>Broker distribuido · estado en tiempo real</p></div><button id="refresh">Actualizar</button></header>
<div class="cards" id="cards"></div><div class="grid"><section><h2>Workers conectados</h2><table><thead><tr><th>Equipo</th><th>Trabajos</th><th>Capacidad</th><th>Último heartbeat</th></tr></thead><tbody id="workers"></tbody></table></section>
<section><h2>Auditorías recientes</h2><table><thead><tr><th>Proyecto</th><th>Estado</th><th>Archivos</th><th>Fecha</th></tr></thead><tbody id="audits"></tbody></table></section></div><p id="message" class="error"></p></main>
<script>
const token=sessionStorage.getItem('codeaudit_monitor_token')||prompt('Token del monitor');if(token)sessionStorage.setItem('codeaudit_monitor_token',token);
async function api(path){const r=await fetch(path,{headers:{Authorization:'Bearer '+token}});if(!r.ok)throw new Error('HTTP '+r.status);return r.json()}
function cell(row,value){const td=document.createElement('td');td.textContent=value??'';row.append(td)}
async function refresh(){try{const s=await api('/api/stats');const cards=document.getElementById('cards');cards.replaceChildren();for(const [label,value] of [['En cola',s.counts.queued||0],['En proceso',s.counts.running||0],['Completados',s.counts.done||0],['Fallidos',s.counts.failed||0],['Workers',s.workers.length],['Masters',s.masters]]){const c=document.createElement('div');c.className='card';const l=document.createElement('div');l.className='label';l.textContent=label;const n=document.createElement('div');n.className='number';n.textContent=value;c.append(l,n);cards.append(c)}
const w=document.getElementById('workers');w.replaceChildren();for(const item of s.workers){const tr=document.createElement('tr');cell(tr,item.name);cell(tr,item.busy);cell(tr,item.capacity);cell(tr,item.last_seen+' s');w.append(tr)}
const a=document.getElementById('audits');a.replaceChildren();for(const item of s.audits){const tr=document.createElement('tr');cell(tr,item.project_name);cell(tr,item.status);cell(tr,item.files_total);cell(tr,new Date(item.created_at*1000).toLocaleString());a.append(tr)}document.getElementById('message').textContent='Actualizado '+new Date().toLocaleTimeString()}catch(e){document.getElementById('message').textContent='No se pudo actualizar: '+e.message}}
document.getElementById('refresh').addEventListener('click',refresh);refresh();setInterval(refresh,3000);
</script></body></html>'''


class Broker:
    def __init__(self, db_path: Path, master_token: str, slave_token: str, monitor_token: str,
                 lease_seconds: int = 900, max_attempts: int = 5):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(db_path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS audits(
            id TEXT PRIMARY KEY, project_name TEXT NOT NULL, commit_hash TEXT,
            files_total INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'queued',
            created_at REAL NOT NULL, updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS jobs(
            id TEXT PRIMARY KEY, audit_id TEXT NOT NULL, file_path TEXT NOT NULL,
            language TEXT NOT NULL, job_type TEXT NOT NULL, model TEXT,
            payload_json TEXT, status TEXT NOT NULL, worker TEXT,
            attempts INTEGER NOT NULL DEFAULT 0, lease REAL NOT NULL DEFAULT 0,
            result_json TEXT, error TEXT, delivered INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL, updated_at REAL NOT NULL,
            FOREIGN KEY(audit_id) REFERENCES audits(id)
        );
        CREATE INDEX IF NOT EXISTS idx_jobs_dispatch ON jobs(status,updated_at);
        CREATE INDEX IF NOT EXISTS idx_jobs_audit ON jobs(audit_id,status);
        CREATE INDEX IF NOT EXISTS idx_jobs_worker ON jobs(worker,status);
        """)
        # Tras reiniciar el Broker ya no existen conexiones/leases vivos.
        now = time.time()
        self.db.execute(
            "UPDATE jobs SET status='queued',worker=NULL,lease=0,"
            "attempts=CASE WHEN attempts>=? THEN ? ELSE attempts END,updated_at=? WHERE status='running'",
            (max_attempts, max(0, max_attempts - 1), now),
        )
        self.db.commit()
        if lease_seconds < 15 or max_attempts < 1 or max_attempts > 20:
            raise ValueError("lease debe ser >= 15 y max_attempts debe estar entre 1 y 20")
        self.master_token = master_token
        self.slave_token = slave_token
        self.monitor_token = monitor_token
        self.lease_seconds = lease_seconds
        self.max_attempts = max_attempts
        self.clients: dict[Any, dict[str, Any]] = {}
        self.lock = asyncio.Lock()

    async def send(self, ws: Any, message: dict[str, Any]) -> None:
        await ws.send(encode(message))

    def _update_audit_status(self, audit_id: str) -> dict[str, int]:
        rows = self.db.execute(
            "SELECT status,COUNT(*) AS n FROM jobs WHERE audit_id=? GROUP BY status", (audit_id,)
        ).fetchall()
        counts = {row["status"]: row["n"] for row in rows}
        total = sum(counts.values())
        terminal = counts.get("done", 0) + counts.get("failed", 0)
        if total and terminal == total:
            status = "completed_with_errors" if counts.get("failed", 0) else "completed"
        elif total:
            status = "running"
        else:
            status = "queued"
        self.db.execute("UPDATE audits SET status=?,updated_at=? WHERE id=?", (status, time.time(), audit_id))
        self.db.commit()
        return {**counts, "total": total}

    async def replay_results(self, ws: Any) -> None:
        rows = self.db.execute(
            "SELECT id,audit_id,file_path,status,result_json,error FROM jobs "
            "WHERE status IN ('done','failed') AND delivered=0 ORDER BY created_at LIMIT 500"
        ).fetchall()
        for row in rows:
            if row["status"] == "done":
                result = json.loads(row["result_json"] or "{}")
                await self.send(ws, {
                    "type": "result", "id": row["id"], "audit_id": row["audit_id"],
                    "file_path": row["file_path"], "findings": result.get("findings", []),
                    "model": result.get("model"),
                })
            else:
                await self.send(ws, {
                    "type": "job_failed", "id": row["id"], "audit_id": row["audit_id"],
                    "file_path": row["file_path"], "error": row["error"] or "Trabajo fallido",
                })

    def _compatible(self, worker: dict[str, Any], job: sqlite3.Row) -> bool:
        languages = worker.get("languages", ["*"])
        models = worker.get("models", ["*"])
        language_ok = "*" in languages or job["language"] in languages
        model_ok = not job["model"] or "*" in models or job["model"] in models
        return language_ok and model_ok

    async def schedule(self) -> None:
        terminal_expired: list[str] = []
        touched_audits: set[str] = set()
        async with self.lock:
            now = time.time()
            expired = self.db.execute(
                "SELECT id,worker FROM jobs WHERE status='running' AND lease<?", (now,)
            ).fetchall()
            for row in expired:
                job_row = self.db.execute("SELECT audit_id,attempts FROM jobs WHERE id=?", (row["id"],)).fetchone()
                is_terminal = bool(job_row and job_row["attempts"] >= self.max_attempts)
                self.db.execute(
                    "UPDATE jobs SET status=?,worker=NULL,lease=0,error='Lease expirado', "
                    "payload_json=CASE WHEN ? THEN NULL ELSE payload_json END,updated_at=? WHERE id=?",
                    ("failed" if is_terminal else "queued", 1 if is_terminal else 0, now, row["id"]),
                )
                if job_row:
                    touched_audits.add(job_row["audit_id"])
                if is_terminal:
                    terminal_expired.append(row["id"])
                for client in self.clients.values():
                    client["assigned"].discard(row["id"])
            self.db.commit()

            queued = self.db.execute(
                "SELECT * FROM jobs WHERE status='queued' AND attempts<? ORDER BY created_at LIMIT 1000",
                (self.max_attempts,),
            ).fetchall()
            for ws, client in list(self.clients.items()):
                socket_state = getattr(getattr(ws, "state", None), "name", None)
                if client["role"] != "slave" or socket_state != "OPEN":
                    continue
                while len(client["assigned"]) < client["capacity"]:
                    job = next((item for item in queued if item["status"] == "queued" and self._compatible(client, item)), None)
                    if job is None:
                        break
                    self.db.execute(
                        "UPDATE jobs SET status='running',worker=?,attempts=attempts+1,lease=?,updated_at=? WHERE id=? AND status='queued'",
                        (client["name"], now + self.lease_seconds, now, job["id"]),
                    )
                    self.db.commit()
                    client["assigned"].add(job["id"])
                    try:
                        payload = json.loads(job["payload_json"] or "{}")
                        await self.send(ws, {
                            "type": "job", "id": job["id"], "audit_id": job["audit_id"],
                            "file_path": job["file_path"], "language": job["language"],
                            "job_type": job["job_type"], "model": job["model"], "payload": payload,
                        })
                        # Evita volver a seleccionar el mismo objeto sqlite.Row.
                        queued = [item for item in queued if item["id"] != job["id"]]
                    except Exception:
                        client["assigned"].discard(job["id"])
                        terminal_send_failure = self.db.execute(
                            "SELECT attempts,audit_id FROM jobs WHERE id=?", (job["id"],)
                        ).fetchone()
                        terminal = bool(terminal_send_failure and terminal_send_failure["attempts"] >= self.max_attempts)
                        self.db.execute(
                            "UPDATE jobs SET status=?,worker=NULL,lease=0,error='No se pudo enviar al worker',"
                            "payload_json=CASE WHEN ? THEN NULL ELSE payload_json END,updated_at=? WHERE id=?",
                            ("failed" if terminal else "queued", 1 if terminal else 0, time.time(), job["id"]),
                        )
                        self.db.commit()
                        if terminal:
                            terminal_expired.append(job["id"])
                            if terminal_send_failure:
                                touched_audits.add(terminal_send_failure["audit_id"])
                        break
        for audit_id in touched_audits:
            self._update_audit_status(audit_id)
        for job_id in terminal_expired:
            await self.deliver_job(job_id)

    async def _handle_master(self, ws: Any, message: dict[str, Any]) -> None:
        kind = message.get("type")
        if kind == "audit_start":
            audit_id = require_string(message, "audit_id", 80)
            project_name = require_string(message, "project_name", 240)
            commit_hash = message.get("commit_hash")
            if commit_hash is not None and (not isinstance(commit_hash, str) or len(commit_hash) > 64):
                raise ValueError("commit_hash no válido")
            files_total = int(message.get("files_total", 0))
            if not 0 <= files_total <= 100_000:
                raise ValueError("files_total no válido")
            now = time.time()
            self.db.execute(
                "INSERT INTO audits(id,project_name,commit_hash,files_total,status,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at",
                (audit_id, project_name, commit_hash, files_total, "queued", now, now),
            )
            self.db.commit()
            await self.send(ws, {"type": "audit_started", "audit_id": audit_id})

        elif kind == "enqueue":
            audit_id = require_string(message, "audit_id", 80)
            jobs = message.get("jobs")
            if not isinstance(jobs, list) or not 1 <= len(jobs) <= MAX_JOBS_PER_ENQUEUE:
                raise ValueError(f"enqueue requiere entre 1 y {MAX_JOBS_PER_ENQUEUE} trabajos")
            if not self.db.execute("SELECT 1 FROM audits WHERE id=?", (audit_id,)).fetchone():
                raise ValueError("La auditoría debe registrarse antes de encolar trabajos")
            inserted = 0
            now = time.time()
            for job in jobs:
                if not isinstance(job, dict):
                    continue
                job_id = require_string(job, "id", 128)
                if job.get("audit_id") != audit_id:
                    continue
                file_path = safe_relative_path(require_string(job, "file_path", 1024))
                language = require_string(job, "language", 50)
                job_type = require_string(job, "job_type", 50)
                model = job.get("model")
                if model is not None and (not isinstance(model, str) or len(model) > 120):
                    continue
                payload = job.get("payload")
                if not isinstance(payload, dict):
                    continue
                payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                if len(payload_json.encode("utf-8")) > MAX_JOB_PAYLOAD_BYTES:
                    continue
                if payload.get("target_file") != file_path or not isinstance(payload.get("code"), str):
                    continue
                cur = self.db.execute(
                    "INSERT OR IGNORE INTO jobs(id,audit_id,file_path,language,job_type,model,payload_json,status,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (job_id, audit_id, file_path, language, job_type, model, payload_json, "queued", now, now),
                )
                inserted += cur.rowcount
            self.db.commit()
            self._update_audit_status(audit_id)
            await self.send(ws, {"type": "enqueued", "audit_id": audit_id, "inserted": inserted})
            await self.schedule()

        elif kind == "audit_status":
            audit_id = require_string(message, "audit_id", 80)
            counts = self._update_audit_status(audit_id)
            audit = self.db.execute("SELECT status FROM audits WHERE id=?", (audit_id,)).fetchone()
            await self.send(ws, {
                "type": "audit_status", "audit_id": audit_id,
                "status": audit["status"] if audit else "unknown", "counts": counts,
            })

        elif kind == "ack":
            job_id = require_string(message, "id", 128)
            self.db.execute(
                "UPDATE jobs SET delivered=1,updated_at=? WHERE id=? AND status IN ('done','failed')",
                (time.time(), job_id),
            )
            self.db.commit()

        elif kind == "replay_results":
            await self.replay_results(ws)

        elif kind == "stats":
            await self.send(ws, {"type": "stats", "data": self.stats()})

    async def _handle_slave(self, ws: Any, message: dict[str, Any]) -> None:
        kind = message.get("type")
        client = self.clients.get(ws)
        if not client:
            return
        if kind == "heartbeat":
            ids = message.get("ids", [])
            if not isinstance(ids, list):
                ids = []
            active = set(str(item) for item in ids) & client["assigned"]
            if active:
                now = time.time()
                self.db.executemany(
                    "UPDATE jobs SET lease=?,updated_at=? WHERE id=? AND status='running' AND worker=?",
                    [(now + self.lease_seconds, now, job_id, client["name"]) for job_id in active],
                )
                self.db.commit()
            client["seen"] = time.time()

        elif kind == "result":
            job_id = require_string(message, "id", 128)
            if job_id not in client["assigned"]:
                return
            findings = message.get("findings", [])
            if not isinstance(findings, list) or len(findings) > 100:
                raise ValueError("Lista de hallazgos no válida")
            result_json = json.dumps({"findings": findings, "model": message.get("model")}, ensure_ascii=False)
            if len(result_json.encode("utf-8")) > 1_000_000:
                raise ValueError("Resultado demasiado grande")
            now = time.time()
            self.db.execute(
                "UPDATE jobs SET status='done',payload_json=NULL,result_json=?,error=NULL,lease=0,updated_at=? "
                "WHERE id=? AND status='running' AND worker=?",
                (result_json, now, job_id, client["name"]),
            )
            self.db.commit()
            client["assigned"].discard(job_id)
            row = self.db.execute("SELECT audit_id FROM jobs WHERE id=?", (job_id,)).fetchone()
            if row:
                self._update_audit_status(row["audit_id"])
            await self.deliver_job(job_id)
            await self.schedule()

        elif kind == "failed":
            job_id = require_string(message, "id", 128)
            if job_id not in client["assigned"]:
                return
            error = str(message.get("error", "Error del trabajador"))[:1000]
            now = time.time()
            row = self.db.execute("SELECT audit_id,attempts,file_path FROM jobs WHERE id=? AND worker=?", (job_id, client["name"])).fetchone()
            if not row:
                client["assigned"].discard(job_id)
                return
            terminal = row["attempts"] >= self.max_attempts
            self.db.execute(
                "UPDATE jobs SET status=?,worker=NULL,lease=0,error=?, "
                "payload_json=CASE WHEN ? THEN NULL ELSE payload_json END,updated_at=? WHERE id=?",
                ("failed" if terminal else "queued", error, 1 if terminal else 0, now, job_id),
            )
            self.db.commit()
            client["assigned"].discard(job_id)
            self._update_audit_status(row["audit_id"])
            if terminal:
                await self.deliver_job(job_id)
            await self.schedule()

    async def deliver_job(self, job_id: str) -> None:
        master = next((ws for ws, client in self.clients.items() if client["role"] == "master"), None)
        if not master:
            return
        row = self.db.execute(
            "SELECT id,audit_id,file_path,status,result_json,error FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
        if not row:
            return
        try:
            if row["status"] == "done":
                result = json.loads(row["result_json"] or "{}")
                await self.send(master, {
                    "type": "result", "id": row["id"], "audit_id": row["audit_id"],
                    "file_path": row["file_path"], "findings": result.get("findings", []),
                    "model": result.get("model"),
                })
            elif row["status"] == "failed":
                await self.send(master, {
                    "type": "job_failed", "id": row["id"], "audit_id": row["audit_id"],
                    "file_path": row["file_path"], "error": row["error"] or "Trabajo fallido",
                })
        except websockets.exceptions.ConnectionClosed:
            # El resultado queda persistido con delivered=0 y se reenviará
            # cuando el Master vuelva a conectarse.
            return

    def stats(self) -> dict[str, Any]:
        counts = {row["status"]: row["n"] for row in self.db.execute(
            "SELECT status,COUNT(*) AS n FROM jobs GROUP BY status"
        ).fetchall()}
        workers = []
        for client in self.clients.values():
            if client["role"] == "slave":
                workers.append({
                    "name": client["name"], "busy": len(client["assigned"]),
                    "capacity": client["capacity"], "last_seen": max(0, round(time.time() - client["seen"])),
                    "languages": client["languages"], "models": client["models"],
                })
        audits = [dict(row) for row in self.db.execute(
            "SELECT id,project_name,status,files_total,created_at FROM audits ORDER BY created_at DESC LIMIT 20"
        ).fetchall()]
        return {"counts": counts, "workers": workers,
                "masters": sum(c["role"] == "master" for c in self.clients.values()), "audits": audits}

    async def websocket_handler(self, ws: Any) -> None:
        name = None
        try:
            hello = decode(await asyncio.wait_for(ws.recv(), timeout=10))
            role = hello.get("role")
            token = hello.get("token", "")
            expected = self.master_token if role == "master" else self.slave_token if role == "slave" else None
            if expected is None or not isinstance(token, str) or not hmac.compare_digest(token, expected):
                await ws.close(code=1008, reason="Unauthorized")
                return
            name = str(hello.get("name") or role)[:80]
            if role == "master" and any(c["role"] == "master" for c in self.clients.values()):
                await ws.close(code=1008, reason="Master already connected")
                return
            if role == "slave" and any(c["role"] == "slave" and c["name"] == name for c in self.clients.values()):
                await ws.close(code=1008, reason="Duplicate worker name")
                return
            if role == "slave":
                capacity = max(1, min(8, int(hello.get("capacity", 1))))
                languages = hello.get("languages", ["*"])
                models = hello.get("models", ["*"])
                if not isinstance(languages, list) or not all(isinstance(x, str) for x in languages):
                    languages = ["*"]
                if not isinstance(models, list) or not all(isinstance(x, str) for x in models):
                    models = ["*"]
                self.clients[ws] = {
                    "role": role, "name": name, "capacity": capacity,
                    "languages": languages[:100], "models": models[:50],
                    "assigned": set(), "seen": time.time(),
                }
            else:
                self.clients[ws] = {"role": role, "name": name, "assigned": set(), "seen": time.time()}
            await self.send(ws, {"type": "registered", "role": role})
            print(f"Conectado: {role} {name}", flush=True)
            if role == "master":
                await self.replay_results(ws)
            await self.schedule()

            async for raw in ws:
                message = decode(raw)
                self.clients[ws]["seen"] = time.time()
                if role == "master":
                    await self._handle_master(ws, message)
                else:
                    await self._handle_slave(ws, message)
        except (websockets.exceptions.ConnectionClosed, asyncio.TimeoutError):
            pass
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            print(f"Mensaje rechazado de {name or 'cliente'}: {str(exc)[:180]}", flush=True)
            try:
                await ws.close(code=1003, reason="Invalid message")
            except Exception:
                pass
        except Exception as exc:
            print(f"Error de conexión {name or 'cliente'}: {type(exc).__name__}: {str(exc)[:180]}", flush=True)
        finally:
            client = self.clients.pop(ws, None)
            terminal_disconnect: list[str] = []
            touched_disconnect: set[str] = set()
            if client and client["role"] == "slave" and client["assigned"]:
                async with self.lock:
                    now = time.time()
                    for job_id in client["assigned"]:
                        job_row = self.db.execute(
                            "SELECT audit_id,attempts FROM jobs WHERE id=? AND status='running' AND worker=?",
                            (job_id, client["name"]),
                        ).fetchone()
                        if not job_row:
                            continue
                        terminal = job_row["attempts"] >= self.max_attempts
                        self.db.execute(
                            "UPDATE jobs SET status=?,worker=NULL,lease=0,error='Worker desconectado',"
                            "payload_json=CASE WHEN ? THEN NULL ELSE payload_json END,updated_at=? "
                            "WHERE id=? AND status='running' AND worker=?",
                            ("failed" if terminal else "queued", 1 if terminal else 0,
                             now, job_id, client["name"]),
                        )
                        touched_disconnect.add(job_row["audit_id"])
                        if terminal:
                            terminal_disconnect.append(job_id)
                    self.db.commit()
            if client:
                print(f"Desconectado: {client['role']} {client['name']}", flush=True)
            for audit_id in touched_disconnect:
                self._update_audit_status(audit_id)
            for job_id in terminal_disconnect:
                await self.deliver_job(job_id)
            await self.schedule()

    async def monitor_handler(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            if len(raw) > 16_384:
                raise ValueError("Request too large")
            lines = raw.decode("latin1").split("\r\n")
            request = lines[0].split(" ")
            method, path = request[0], request[1]
            headers = {line.split(":", 1)[0].lower(): line.split(":", 1)[1].strip()
                       for line in lines[1:] if ":" in line}
            if method != "GET":
                body, code, content_type = b"Method Not Allowed", "405 Method Not Allowed", "text/plain"
            elif path == "/health":
                body, code, content_type = b'{"status":"ok"}', "200 OK", "application/json"
            elif path == "/" or path.startswith("/index"):
                body, code, content_type = DASHBOARD.encode(), "200 OK", "text/html; charset=utf-8"
            elif path.startswith("/api/"):
                supplied = headers.get("authorization", "")
                if not hmac.compare_digest(supplied, "Bearer " + self.monitor_token):
                    body, code, content_type = b'{"error":"unauthorized"}', "401 Unauthorized", "application/json"
                elif path == "/api/stats":
                    body, code, content_type = json.dumps(self.stats()).encode(), "200 OK", "application/json"
                else:
                    body, code, content_type = b'{"error":"not_found"}', "404 Not Found", "application/json"
            else:
                body, code, content_type = b"Not Found", "404 Not Found", "text/plain"
            headers_out = (
                f"HTTP/1.1 {code}\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n"
                "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n\r\n"
            ).encode()
            writer.write(headers_out + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def ticker(self) -> None:
        while True:
            await asyncio.sleep(5)
            await self.schedule()

    async def run(self, host: str, port: int, monitor_host: str, monitor_port: int) -> None:
        async with websockets.serve(
            self.websocket_handler, host, port, max_size=2_000_000,
            ping_interval=20, ping_timeout=40, close_timeout=10,
        ):
            monitor = await asyncio.start_server(self.monitor_handler, monitor_host, monitor_port)
            print(f"WebSocket: ws://{host}:{port}", flush=True)
            print(f"Monitor: http://{monitor_host}:{monitor_port}", flush=True)
            try:
                await self.ticker()
            finally:
                monitor.close()
                await monitor.wait_closed()

    def close(self) -> None:
        self.db.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Broker del Code Audit Cluster")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--monitor-host", default="127.0.0.1")
    parser.add_argument("--monitor-port", type=int, default=8766)
    parser.add_argument("--db", type=Path, default=Path("codeaudit_broker.sqlite3"))
    parser.add_argument("--lease", type=int, default=900)
    parser.add_argument("--max-attempts", type=int, default=5)
    return parser


async def async_main(args: argparse.Namespace) -> None:
    load_env_file()
    broker = Broker(
        args.db, get_token("MASTER_TOKEN"), get_token("SLAVE_TOKEN"), get_token("MONITOR_TOKEN"),
        lease_seconds=args.lease, max_attempts=args.max_attempts,
    )
    try:
        await broker.run(args.host, args.port, args.monitor_host, args.monitor_port)
    finally:
        broker.close()


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("Broker detenido.")


if __name__ == "__main__":
    main()
