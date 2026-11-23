import json
import tempfile
import unittest
from pathlib import Path

from codeaudit.audit import build_jobs, deduplicate_findings, normalize_findings
from codeaudit.worker_engine import parse_model_json
from codeaudit.server_app import Broker
from codeaudit.scanner import scan_project
from codeaudit.security import redact_secrets, safe_relative_path
from codeaudit.static_analysis import analyze_file


class ScannerTests(unittest.TestCase):
    def test_scans_source_and_skips_secrets_and_vendor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
            (root / ".env").write_text("API_KEY=should-not-read\n", encoding="utf-8")
            (root / "vendor").mkdir()
            (root / "vendor" / "ignored.py").write_text("print('no')", encoding="utf-8")
            result = scan_project(root)
            self.assertEqual([item.relative_path for item in result.files], ["app.py"])
            self.assertTrue(any(item["path"] == ".env" for item in result.skipped))

    def test_max_files_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a.py", "b.py", "c.py"):
                (root / name).write_text("pass\n", encoding="utf-8")
            result = scan_project(root, max_files=1)
            self.assertEqual(len(result.files), 1)
            self.assertTrue(any(item["reason"].startswith("max_files_reached") for item in result.skipped))

    def test_gitignore_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text("generated.py\n", encoding="utf-8")
            (root / "main.py").write_text("pass\n", encoding="utf-8")
            (root / "generated.py").write_text("pass\n", encoding="utf-8")
            result = scan_project(root)
            self.assertEqual([item.relative_path for item in result.files], ["main.py"])


class BrokerTests(unittest.TestCase):
    def test_running_jobs_are_requeued_after_broker_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "broker.sqlite3"
            args = ("M" * 32, "S" * 32, "T" * 32)
            first = Broker(db_path, *args, lease_seconds=60, max_attempts=5)
            now = 1000.0
            first.db.execute(
                "INSERT INTO audits(id,project_name,files_total,status,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                ("audit", "demo", 1, "running", now, now),
            )
            first.db.execute(
                "INSERT INTO jobs(id,audit_id,file_path,language,job_type,payload_json,status,worker,attempts,lease,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("job", "audit", "a.py", "python", "code_audit", "{}", "running", "worker", 5, 2000, now, now),
            )
            first.db.commit()
            first.close()
            second = Broker(db_path, *args, lease_seconds=60, max_attempts=5)
            row = second.db.execute("SELECT status,attempts,worker,lease FROM jobs WHERE id='job'").fetchone()
            self.assertEqual(row["status"], "queued")
            self.assertEqual(row["attempts"], 4)
            self.assertIsNone(row["worker"])
            self.assertEqual(row["lease"], 0)
            second.close()


class StaticAnalysisTests(unittest.TestCase):
    def test_detects_eval_and_redacts_secret(self):
        code = "eval(user_input)\nAPI_KEY = '1234567890abcdef'\n"
        findings = analyze_file("sample.py", "python", code)
        self.assertTrue(any(item["rule_id"] == "PY-EVAL" for item in findings))
        secret = next(item for item in findings if item["rule_id"] == "GEN-SECRET")
        self.assertNotIn("1234567890abcdef", secret["evidence"])

    def test_secret_redaction(self):
        clean = redact_secrets("API_KEY = 'abcdef1234567890'\nTOKEN: abcdefghijklmnop\n")
        self.assertNotIn("abcdef1234567890", clean)
        self.assertNotIn("abcdefghijklmnop", clean)
        self.assertIn("REDACTED", clean)
        self.assertIn("API_KEY = '[REDACTED]'", clean)

    def test_private_key_redaction_preserves_line_count(self):
        source = "before\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\nafter\n"
        clean = redact_secrets(source)
        self.assertEqual(clean.count("\n"), source.count("\n"))
        self.assertNotIn("secret", clean)


class AuditTests(unittest.TestCase):
    def test_job_creation_and_result_validation(self):
        class File:
            relative_path = "app.py"
            language = "python"
            content = "print('ok')\neval(user_input)\n"
            sha256 = "a" * 64
        job = build_jobs([File()], "audit-1", "gemma3:4b", [], chunk_lines=1)[1]
        findings = normalize_findings([{
            "severity": "high", "category": "security", "title": "Uso peligroso",
            "file": "app.py", "line_start": 2, "line_end": 2,
            "description": "Se evalúa entrada.", "evidence": "eval(user_input)",
            "recommendation": "Eliminar eval.", "confidence": 0.9,
        }], job)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verification"], "evidence_matched")
        invalid = normalize_findings([{
            "severity": "high", "category": "security", "title": "Fuera de rango",
            "file": "app.py", "line_start": 99, "description": "No."}], job)
        self.assertEqual(invalid, [])
        missing_lines = normalize_findings([{
            "severity": "high", "category": "security", "title": "Sin línea",
            "file": "app.py", "description": "Sin ubicación exacta.",
        }], job)
        self.assertEqual(missing_lines, [])

    def test_path_traversal_rejected(self):
        for path in ("../../etc/passwd", "C:\\Windows\\system.ini", "bad\x00name.py"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    safe_relative_path(path)

    def test_long_minified_line_is_fully_chunked(self):
        class File:
            relative_path = "bundle.js"
            language = "javascript"
            content = "x" * 25_000
            sha256 = "b" * 64
        jobs = build_jobs([File()], "audit-large", "model", [], max_chunk_chars=10_000)
        self.assertEqual(len(jobs), 3)
        reconstructed = "".join(job["payload"]["code"] for job in jobs)
        self.assertEqual(reconstructed, File.content)

    def test_model_json_parser(self):
        parsed = parse_model_json('```json\n{"findings": []}\n```')
        self.assertEqual(parsed["findings"], [])

    def test_deduplication(self):
        item = {
            "fingerprint": "static-id", "severity": "medium", "category": "security",
            "title": "Regla estática", "file": "a.py", "line_start": 1,
            "evidence": "eval(user_input)", "confidence": 0.4, "source": "static",
            "verification": "needs_review",
        }
        other = dict(item, fingerprint="llm-id", title="Evaluación dinámica",
                     source="llm", confidence=0.8, verification="evidence_matched")
        result = deduplicate_findings([dict(item), other])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["confidence"], 0.8)
        self.assertEqual(result[0]["source"], "combined")
        self.assertIn("llm", result[0]["sources"])
        self.assertEqual(result[0]["verification"], "evidence_matched")


if __name__ == "__main__":
    unittest.main()
