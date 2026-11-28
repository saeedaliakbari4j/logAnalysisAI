"""Unit and HTTP integration tests for Portable Ollama Full-Log Analyzer."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import PortableLogHandler, build_sample_log, ollama_chat_stream
from log_analyzer import (
    build_smart_digest,
    chunk_log_entries,
    decode_log_bytes,
    filter_entries,
    filter_parsed_log,
    iter_exhaustive_chunks,
    parse_log_file,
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

    def test_streaming_parse_log_file_matches_and_supports_seek_and_search(self) -> None:
        sample = build_sample_log()
        repeated = "\n".join(
            [f"2026-11-28 09:00:{i % 60:02d} INFO  [w1] Heartbeat #{i}" for i in range(600)]
        )
        full_text = f"{sample}\n{repeated}\n2026-11-28 09:10:00 ERROR [w9] Final disk failure on /mnt/data"

        with tempfile.NamedTemporaryFile("wb", delete=False, suffix=".log") as tf:
            tf.write(full_text.encode("utf-8"))
            tmp_path = Path(tf.name)

        try:
            parsed = parse_log_file("disk1", "disk.log", tmp_path, tmp_path.stat().st_size, owns_file=True)
            self.assertEqual(parsed.entries, [])
            self.assertEqual(parsed.summary["levels"]["FATAL"], 1)
            self.assertEqual(parsed.summary["levels"]["ERROR"], 6)
            self.assertGreater(len(parsed.line_offsets), 2)

            # Fast O(1) seek pagination past offset 500
            page = filter_parsed_log(parsed, level="ALL", offset=500, limit=10)
            self.assertEqual(page["total"], parsed.summary["total_lines"])
            self.assertEqual(len(page["items"]), 10)
            self.assertEqual(page["items"][0]["line_no"], 501)

            # Streaming filtered search
            found = filter_parsed_log(parsed, level="ERROR", query="Final disk failure")
            self.assertEqual(found["total"], 1)
            self.assertIn("Final disk failure", found["items"][0]["text"])

            # Smart digest + Q&A excerpts + exhaustive iterator on disk-backed file
            digest = build_smart_digest(parsed, max_chars=24000)
            self.assertTrue(len(digest) >= 1)
            self.assertIn("OutOfMemoryError", "\n".join(c["text"] for c in digest))
            excerpts = search_relevant_excerpts(parsed, "Final disk failure")
            self.assertIn("Final disk failure", excerpts)
            ex_chunks = list(iter_exhaustive_chunks(parsed, max_chars=8000))
            self.assertGreaterEqual(len(ex_chunks), 2)
            parsed.close()
            self.assertFalse(tmp_path.exists())
        finally:
            tmp_path.unlink(missing_ok=True)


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

    def test_ollama_chat_stream_sends_think_false_and_gpu_options_and_retries_on_400(self) -> None:
        from http.server import BaseHTTPRequestHandler

        captured_payloads: list[dict] = []

        class MockOllamaHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured_payloads.append(body)
                if "think" in body and len(captured_payloads) == 1:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'{"error":"unknown field think"}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                self.wfile.write(b'{"message":{"content":"OK"},"done":false}\n')
                self.wfile.write(b'{"message":{"content":"!"},"done":true,"eval_count":20,"eval_duration":200000000}\n')

        mock_server = ThreadingHTTPServer(("127.0.0.1", 0), MockOllamaHandler)
        mock_port = mock_server.server_address[1]
        t = threading.Thread(target=mock_server.serve_forever, daemon=True)
        t.start()
        try:
            stats: dict = {}
            out = ollama_chat_stream(
                f"http://127.0.0.1:{mock_port}",
                "qwen3.5:2b",
                [{"role": "user", "content": "hi"}],
                options={"num_ctx": 8192, "num_gpu": 999},
                think=False,
                stats_out=stats,
            )
            self.assertEqual(out, "OK!")
            self.assertEqual(len(captured_payloads), 2)
            self.assertIs(captured_payloads[0]["think"], False)
            self.assertNotIn("think", captured_payloads[1])
            self.assertEqual(captured_payloads[1]["options"]["num_gpu"], 999)
            self.assertEqual(stats["tok_per_sec"], 100.0)
        finally:
            mock_server.shutdown()
            mock_server.server_close()

    def test_chunked_upload_and_sse_parse_pipeline(self) -> None:
        base = f"http://127.0.0.1:{self.port}"
        sample = build_sample_log().encode("utf-8")
        mid = len(sample) // 2

        init_req = urllib.request.Request(
            f"{base}/api/log/upload/init",
            data=json.dumps({"filename": "chunked.log", "size_bytes": len(sample)}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(init_req, timeout=5) as r:
            upload_id = json.loads(r.read().decode("utf-8"))["upload_id"]

        for part in (sample[:mid], sample[mid:]):
            c_req = urllib.request.Request(
                f"{base}/api/log/upload/chunk?upload_id={upload_id}",
                data=part,
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with urllib.request.urlopen(c_req, timeout=5) as r:
                self.assertTrue(json.loads(r.read().decode("utf-8"))["ok"])

        fin_req = urllib.request.Request(
            f"{base}/api/log/upload/finish",
            data=json.dumps({"upload_id": upload_id}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        done_summary = None
        with urllib.request.urlopen(fin_req, timeout=10) as r:
            for raw in r:
                line = raw.decode("utf-8", errors="replace").strip()
                if line.startswith("data: "):
                    payload = json.loads(line[6:])
                    if "summary" in payload:
                        done_summary = payload["summary"]

        self.assertIsNotNone(done_summary)
        assert done_summary is not None
        self.assertEqual(done_summary["levels"]["FATAL"], 1)
        self.assertEqual(done_summary["levels"]["ERROR"], 5)

        with urllib.request.urlopen(f"{base}/api/log/lines?log_id={done_summary['log_id']}&offset=5&limit=5", timeout=5) as r:
            lines_data = json.loads(r.read().decode("utf-8"))
        self.assertEqual(len(lines_data["items"]), 5)
        self.assertEqual(lines_data["items"][0]["line_no"], 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
