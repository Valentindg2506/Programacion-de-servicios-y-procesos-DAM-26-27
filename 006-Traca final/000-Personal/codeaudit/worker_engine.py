from __future__ import annotations

import argparse
import asyncio
import json
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from typing import Any

import websockets

from .config import env_int, get_token, load_env_file
from .prompts import SYSTEM_PROMPT, build_user_prompt
from .protocol import decode, encode


def parse_model_json(content: str) -> dict[str, Any]:
    content = content.strip()
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        start, end = content.find("{"), content.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("Ollama no devolvió JSON válido")
        parsed = json.loads(content[start:end + 1])
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list):
        raise ValueError("La respuesta JSON debe contener una lista findings")
    return parsed


class OllamaClient:
    def __init__(self, base_url: str, timeout: int, num_predict: int):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.num_predict = num_predict

    def audit(self, job: dict[str, Any], default_model: str) -> tuple[list[dict], str]:
        model = str(job.get("model") or default_model)
        user_prompt = build_user_prompt(job["payload"])
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "keep_alive": "30m",
            "options": {"temperature": 0.1, "num_predict": self.num_predict},
        }
        request = Request(
            self.base_url + "/api/chat", data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read(500).decode("utf-8", errors="replace")
            raise RuntimeError(f"Ollama HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError) as exc:
            raise RuntimeError(f"No se pudo conectar con Ollama: {exc}") from exc
        content = data.get("message", {}).get("content", "")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Ollama devolvió una respuesta vacía")
        parsed = parse_model_json(content)
        findings = parsed["findings"]
        if len(findings) > 100:
            findings = findings[:100]
        return findings, model


class Slave:
    def __init__(self, server: str, token: str, ollama: OllamaClient, model: str,
                 name: str, languages: list[str], prefetch: int, concurrency: int):
        self.server = server
        self.token = token
        self.ollama = ollama
        self.model = model
        self.name = name
        self.languages = languages
        self.prefetch = max(1, min(8, prefetch))
        self.concurrency = max(1, min(4, concurrency))
        self.stopping = False

    async def run(self) -> None:
        while not self.stopping:
            try:
                async with websockets.connect(
                    self.server, max_size=2_000_000, ping_interval=20, ping_timeout=40,
                    close_timeout=10,
                ) as ws:
                    await ws.send(encode({
                        "role": "slave", "token": self.token, "name": self.name,
                        "capacity": self.prefetch,
                        "languages": self.languages,
                        "models": [self.model],
                    }))
                    response = decode(await asyncio.wait_for(ws.recv(), timeout=10))
                    if response.get("type") != "registered":
                        raise RuntimeError("El servidor rechazó el registro")
                    print(
                        f"Conectado como {self.name} | modelo={self.model} | "
                        f"concurrencia={self.concurrency} | capacidad={self.prefetch}", flush=True,
                    )
                    await self._connected_session(ws)
            except asyncio.CancelledError:
                raise
            except (OSError, websockets.exceptions.ConnectionClosed, asyncio.TimeoutError, RuntimeError) as exc:
                print(f"Conexión interrumpida: {exc}. Reintentando en 5 s.", flush=True)
                await asyncio.sleep(5)

    async def _connected_session(self, ws: Any) -> None:
        queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=self.prefetch)
        active: set[str] = set()
        active_lock = asyncio.Lock()
        stop = asyncio.Event()

        async def heartbeat() -> None:
            while not stop.is_set():
                await asyncio.sleep(15)
                async with active_lock:
                    ids = list(active)
                if ids:
                    await ws.send(encode({"type": "heartbeat", "ids": ids}))

        async def consumer(worker_number: int) -> None:
            while not stop.is_set():
                job = await queue.get()
                job_id = str(job.get("id", "unknown"))
                print(f"[{worker_number}] Analizando {job.get('file_path')} ({job_id[:10]})", flush=True)
                try:
                    findings, used_model = await asyncio.to_thread(self.ollama.audit, job, self.model)
                    await ws.send(encode({
                        "type": "result", "id": job_id, "findings": findings, "model": used_model,
                    }))
                    print(f"[{worker_number}] Completado {job_id[:10]} | hallazgos={len(findings)}", flush=True)
                except (websockets.exceptions.ConnectionClosed, OSError):
                    raise
                except Exception as exc:
                    try:
                        await ws.send(encode({"type": "failed", "id": job_id, "error": str(exc)[:1000]}))
                    except Exception:
                        raise
                    print(f"[{worker_number}] Falló {job_id[:10]}: {exc}", flush=True)
                finally:
                    async with active_lock:
                        active.discard(job_id)
                    job.clear()
                    queue.task_done()

        consumers = [asyncio.create_task(consumer(i + 1)) for i in range(self.concurrency)]
        heartbeat_task = asyncio.create_task(heartbeat())
        try:
            async for raw in ws:
                message = decode(raw)
                if message.get("type") != "job":
                    continue
                job_id = message.get("id")
                if not isinstance(job_id, str) or not job_id:
                    continue
                job = message
                async with active_lock:
                    active.add(job_id)
                await queue.put(job)
        finally:
            stop.set()
            for task in consumers + [heartbeat_task]:
                task.cancel()
            await asyncio.gather(*consumers, heartbeat_task, return_exceptions=True)
            while not queue.empty():
                try:
                    queued = queue.get_nowait()
                    async with active_lock:
                        active.discard(str(queued.get("id", "")))
                    queued.clear()
                    queue.task_done()
                except asyncio.QueueEmpty:
                    break


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Worker de Code Audit Cluster")
    parser.add_argument("--server", default=None)
    parser.add_argument("--ollama", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--name", default=socket.gethostname())
    parser.add_argument("--languages", default="*")
    parser.add_argument("--prefetch", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=None)
    parser.add_argument("--num-predict", type=int, default=None)
    return parser


async def async_main(args: argparse.Namespace) -> None:
    load_env_file()
    server = args.server or __import__("os").getenv("CODEAUDIT_SERVER", "ws://127.0.0.1:8765")
    model = args.model or __import__("os").getenv("CODEAUDIT_MODEL", "gemma3:4b")
    ollama_url = args.ollama or __import__("os").getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    timeout = args.timeout or env_int("CODEAUDIT_OLLAMA_TIMEOUT", 900, 30, 7200)
    num_predict = args.num_predict or env_int("CODEAUDIT_NUM_PREDICT", 1800, 128, 8192)
    languages = [x.strip().lower() for x in args.languages.split(",") if x.strip()] or ["*"]
    client = OllamaClient(ollama_url, timeout, num_predict)
    slave = Slave(server, get_token("SLAVE_TOKEN"), client, model, args.name,
                  languages, args.prefetch, args.concurrency)
    await slave.run()


def main() -> None:
    args = build_parser().parse_args()
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("Worker detenido.")


if __name__ == "__main__":
    main()
