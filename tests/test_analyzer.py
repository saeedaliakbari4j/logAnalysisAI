"""Unit and HTTP integration tests for Portable Ollama Full-Log Analyzer."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import PortableLogHandler, build_sample_log
from log_analyzer import (
    build_smart_digest,
    chunk_log_entries,
    decode_log_bytes,
    filter_entries,
    parse_log_text,
    search_relevant_excerpts,
)


class LogAnalyzerTests(unittest.TestCase):
    def test_decode_utf8_and_cp1256(self) -> None:
        text_utf8 = "2026-11-28 10:00:00 INFO سلام"
        decoded, enc = decode_log_bytes(text_utf8.encode("utf-8"))
        self.assertEqual(decoded, text_utf8)
        self.assertIn("utf-8", enc)

        text_cp1256 = "خطا در اتصال"
        decoded_cp, enc_cp = decode_log_bytes(text_cp1256.encode("cp1256"))
        self.assertEqual(decoded_cp, text_cp1256)
        self.assertEqual(enc_cp, "cp1256")

    def test_parse_groups_errors_and_skips_stack_double_count(self) -> None:
        sample = build_sample_log()
        parsed = parse_log_text("test1", "sample.log", sample, len(sample.encode("utf-8")))
        levels = parsed.summary["levels"]
        self.assertEqual(levels["FATAL"], 1)
        self.assertEqual(levels["ERROR"], 5)
        self.assertEqual(levels["WARN"], 5)
        # Ensure "WARN ... Failed login attempt" stayed WARN rather than ERROR
        warn_login_lines = [e for e in parsed.entries if "Failed login attempt" in e.raw]
        self.assertEqual(len(warn_login_lines), 3)
        self.assertTrue(all(e.level == "WARN" for e in warn_login_lines))
        self.assertEqual(parsed.summary["first_timestamp"], "2026-11-28 08:12:01,114")
        self.assertEqual(parsed.summary["last_timestamp"], "2026-11-28 08:30:02,004")
        self.assertTrue(len(parsed.summary["top_issues"]) >= 4)
        self.assertEqual(parsed.summary["http_statuses"].get("500"), 1)
        self.assertEqual(parsed.summary["http_statuses"].get("503"), 1)

    def test_chunk_preserves_all_lines_and_respects_stack_boundaries(self) -> None:
        lines = []
        for i in range(1, 201):
            lines.append(f"2026-11-28 12:00:{i % 60:02d} ERROR [w1] Request {i} failed")
            lines.append("java.lang.RuntimeException: boom")
            lines.append("\tat com.pld.Test.run(Test.java:10)")
        raw = "\n".join(lines)
        parsed = parse_log_text("c1", "big.log", raw, len(raw.encode("utf-8")))
        chunks = chunk_log_entries(parsed.entries, max_chars=2500)
        self.assertGreater(len(chunks), 2)
        total_lines_chunked = sum(c["line_count"] for c in chunks)
        self.assertEqual(total_lines_chunked, len(parsed.entries))
        self.assertEqual(chunks[0]["start_line"], 1)
        self.assertEqual(chunks[-1]["end_line"], len(parsed.entries))

    def test_filter_and_search_excerpts(self) -> None:
        sample = build_sample_log()
        parsed = parse_log_text("f1", "sample.log", sample, len(sample.encode("utf-8")))
        err_only = filter_entries(parsed.entries, level="ERRORS_ONLY")
        self.assertGreater(err_only["total"], 0)
        regex_res = filter_entries(parsed.entries, query=r"ORD-9042\d", use_regex=True)
        self.assertEqual(regex_res["total"], 2)
        excerpts = search_relevant_excerpts(parsed, "Why did OutOfMemoryError happen?")
        self.assertIn("OutOfMemoryError", excerpts)

    def test_smart_digest_compresses_9mb_log_fast(self) -> None:
        # Simulate a ~9 MB repetitive portal log (~80,000 lines)
        info_line = "2026-11-28 09:00:00,100 INFO  [http-nio-8080-exec-1] com.pld.portal.AccessLog - \"GET /api/v1/health HTTP/1.1\" 200 12ms ip=10.12.4.15\n"
        err_block = (
            "2026-11-28 09:05:11,222 ERROR [http-nio-8080-exec-3] com.pld.portal.orders.InvoiceService - Timeout for orderId=ORD-1001\n"
            "java.sql.SQLTransientConnectionException: Connection timed out\n"
            "\tat com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:197)\n"
        )
        chunk_block = (info_line * 800) + err_block
        raw = chunk_block * 100  # ~9 MB
        self.assertGreater(len(raw), 8_000_000)

        import time
        t0 = time.time()
        parsed = parse_log_text("big9mb", "portal-9mb.log", raw, len(raw.encode("utf-8")))
        digest = build_smart_digest(parsed, max_chars=24000)
        elapsed = time.time() - t0

        self.assertLess(elapsed, 5.0)
        self.assertEqual(parsed.summary["levels"]["ERROR"], 100)
        self.assertLessEqual(len(digest), 2)
        combined = "\n".join(c["text"] for c in digest)
        self.assertIn("SQLTransientConnectionException", combined)


class ServerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PortableLogHandler)
        cls.server.ollama_url = "http://127.0.0.1:11434"  # type: ignore[attr-defined]
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_health_static_upload_and_lines(self) -> None:
        base = f"http://127.0.0.1:{self.port}"
        with urllib.request.urlopen(f"{base}/api/health", timeout=5) as r:
            health = json.loads(r.read().decode("utf-8"))
        self.assertTrue(health["ok"])

        with urllib.request.urlopen(f"{base}/", timeout=5) as r:
            html = r.read().decode("utf-8")
        self.assertIn("Ollama", html)

        sample = build_sample_log()
        req = urllib.request.Request(
            f"{base}/api/log/analyze-static",
            data=json.dumps({"filename": "pld.log", "content": sample}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            res = json.loads(r.read().decode("utf-8"))
        self.assertTrue(res["ok"])
        log_id = res["summary"]["log_id"]

        with urllib.request.urlopen(f"{base}/api/log/lines?log_id={log_id}&level=FATAL", timeout=5) as r:
            lines_res = json.loads(r.read().decode("utf-8"))
        self.assertGreaterEqual(lines_res["total"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
