#!/usr/bin/env python3
"""logAnalysisAI — Portable Full-Log Analyzer Web App backed by local Ollama.

Zero external dependencies — uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import json
import mimetypes
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from collections import OrderedDict
from email.parser import BytesParser
from email.policy import default as email_default
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from log_analyzer import (
    ParsedLog,
    build_smart_digest,
    chunk_log_entries,
    decode_log_bytes,
    filter_parsed_log,
    format_summary_for_llm,
    iter_exhaustive_chunks,
    parse_log_file,
    parse_log_text,
    search_relevant_excerpts,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
if not DEFAULT_OLLAMA_URL.startswith(("http://", "https://")):
    DEFAULT_OLLAMA_URL = f"http://{DEFAULT_OLLAMA_URL}"

MAX_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024  # 10 GB streaming limit
MAX_JSON_BODY_BYTES = 64 * 1024 * 1024  # 64 MB limit for in-memory JSON/pasted payloads
MAX_STORED_LOGS = 8
STREAM_COPY_CHUNK = 1024 * 1024  # 1 MB streaming buffer

LOG_STORE_LOCK = threading.Lock()
LOG_STORE: OrderedDict[str, ParsedLog] = OrderedDict()

UPLOAD_SESSIONS_LOCK = threading.Lock()
UPLOAD_SESSIONS: dict[str, dict[str, Any]] = {}

ANALYSIS_PRESETS: dict[str, dict[str, str]] = {
    "comprehensive": {
        "fa": (
            "یک گزارش تحلیل جامع، دقیق و ساختاریافته از کل لاگ ارائه بده شامل:\n"
            "1. خلاصه وضعیت کلی و سلامت سیستم (Executive Summary)\n"
            "2. خطاهای بحرانی و ریشه‌یابی مشکلات اصلی (Root Cause Analysis) با ذکر شماره خط و زمان\n"
            "3. الگوهای تکرارشونده، هشدارها و ناهنجاری‌ها\n"
            "4. گلوگاه‌های احتمالی عملکرد یا خطاهای شبکه/دیتابیس/API\n"
            "5. پیشنهادهای عملی و اولویت‌بندی‌شده برای رفع مشکلات"
        ),
        "en": (
            "Provide a comprehensive, structured diagnostic report of the entire log including:\n"
            "1. Executive Summary & overall system health\n"
            "2. Critical errors & Root Cause Analysis (citing exact line numbers & timestamps)\n"
            "3. Recurring patterns, warnings, and anomalies\n"
            "4. Performance bottlenecks or network/database/API failures\n"
            "5. Prioritized, actionable remediation steps"
        ),
    },
    "errors": {
        "fa": (
            "تمرکز ویژه روی تمام خطاها (FATAL/ERROR)، استثناها (Exceptions) و Stack Traceها داشته باش. "
            "برای هر خطای مهم: علت احتمالی، اولین و آخرین زمان رخداد، شماره خطوط مرتبط و راه‌حل رفع آن را توضیح بده."
        ),
        "en": (
            "Focus specifically on all FATAL/ERROR entries, exceptions, and stack traces. "
            "For each major error, explain the probable root cause, first/last occurrence, line numbers, and concrete fix."
        ),
    },
    "security": {
        "fa": (
            "لاگ را از دیدگاه امنیتی بررسی کن: تلاش‌های ناموفق ورود، خطاهای 401/403، IPهای مشکوک، "
            "درخواست‌های غیرعادی، نشت اطلاعات حساس در لاگ، یا نشانه‌های حمله/اسکن را با ذکر شماره خط گزارش کن."
        ),
        "en": (
            "Audit the log from a security perspective: failed logins, 401/403 spikes, suspicious IPs, "
            "unusual request patterns, sensitive data exposure in logs, or scanning/attack indicators with line numbers."
        ),
    },
    "performance": {
        "fa": (
            "لاگ را برای یافتن مشکلات عملکردی تحلیل کن: تایم‌اوت‌ها (Timeout)، کوئری‌های کند، خطاهای 502/503/504، "
            "کمبود حافظه/منابع، یا تاخیرهای غیرعادی را به همراه زمان و شماره خط استخراج کن."
        ),
        "en": (
            "Analyze the log for performance issues: timeouts, slow queries, 502/503/504 errors, "
            "memory/resource exhaustion, or latency spikes with timestamps and line numbers."
        ),
    },
}


def store_parsed_log(parsed: ParsedLog) -> None:
    """Store a parsed log in bounded thread-safe memory, cleaning up evicted temp files."""
    evicted: list[ParsedLog] = []
    with LOG_STORE_LOCK:
        if parsed.log_id in LOG_STORE:
            LOG_STORE.move_to_end(parsed.log_id)
        LOG_STORE[parsed.log_id] = parsed
        while len(LOG_STORE) > MAX_STORED_LOGS:
            _, old = LOG_STORE.popitem(last=False)
            evicted.append(old)
    for item in evicted:
        item.close()


def _cleanup_all_temp_files() -> None:
    with LOG_STORE_LOCK:
        for item in LOG_STORE.values():
            item.close()
        LOG_STORE.clear()
    with UPLOAD_SESSIONS_LOCK:
        for sess in UPLOAD_SESSIONS.values():
            Path(sess["path"]).unlink(missing_ok=True)
        UPLOAD_SESSIONS.clear()


atexit.register(_cleanup_all_temp_files)


def get_parsed_log(log_id: str) -> ParsedLog | None:
    """Retrieve a stored parsed log by ID."""
    with LOG_STORE_LOCK:
        parsed = LOG_STORE.get(log_id)
        if parsed is not None:
            LOG_STORE.move_to_end(log_id)
        return parsed


def normalize_ollama_url(raw_url: str | None) -> str:
    """Validate and normalize an Ollama base URL."""
    url = (raw_url or DEFAULT_OLLAMA_URL).strip().rstrip("/")
    if not url:
        return DEFAULT_OLLAMA_URL
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    parsed = urllib.parse.urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid Ollama URL")
    return f"{parsed.scheme}://{parsed.netloc}"


def ollama_request_json(base_url: str, path: str, payload: dict[str, Any] | None = None, timeout: int = 15) -> dict[str, Any]:
    """Perform a synchronous JSON GET/POST request against local Ollama."""
    target = f"{base_url}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(target, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return json.loads(body) if body else {}


def fetch_ollama_ps(base_url: str, timeout: int = 5) -> list[dict[str, Any]]:
    """Return running Ollama models with computed GPU/VRAM offload percentage."""
    try:
        data = ollama_request_json(base_url, "/api/ps", timeout=timeout)
    except Exception:
        return []
    models_out: list[dict[str, Any]] = []
    for item in data.get("models") or []:
        total_size = int(item.get("size") or 0)
        vram_size = int(item.get("size_vram") or 0)
        gpu_pct = round((vram_size / total_size) * 100) if total_size > 0 else 0
        models_out.append(
            {
                "name": item.get("name") or item.get("model") or "",
                "size": total_size,
                "size_vram": vram_size,
                "gpu_percent": gpu_pct,
                "context_length": item.get("context_length"),
                "runner": item.get("runner"),
            }
        )
    return models_out


def ollama_chat_stream(
    base_url: str,
    model: str,
    messages: list[dict[str, str]],
    options: dict[str, Any] | None = None,
    think: bool | None = False,
    timeout: int = 300,
    on_token: Any = None,
    abort_event: threading.Event | None = None,
    stats_out: dict[str, Any] | None = None,
) -> str:
    """Stream a chat completion from Ollama with keep_alive, GPU/think options, and abort support."""
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": True,
        "keep_alive": "10m",
    }
    if think is not None:
        payload["think"] = think
    if options:
        payload["options"] = options

    def _open_stream(body_payload: dict[str, Any]) -> Any:
        req = urllib.request.Request(
            f"{base_url}/api/chat",
            data=json.dumps(body_payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/x-ndjson"},
            method="POST",
        )
        return urllib.request.urlopen(req, timeout=timeout)

    try:
        resp_ctx = _open_stream(payload)
    except urllib.error.HTTPError as exc:
        # Older Ollama builds reject the "think" field with HTTP 400; retry cleanly without it.
        if exc.code == 400 and "think" in payload:
            exc.close()
            fallback_payload = dict(payload)
            fallback_payload.pop("think", None)
            resp_ctx = _open_stream(fallback_payload)
        else:
            raise

    full_parts: list[str] = []
    with resp_ctx as resp:
        for raw_line in resp:
            if abort_event is not None and abort_event.is_set():
                break
            if not raw_line:
                continue
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            chunk = json.loads(line)
            if chunk.get("error"):
                raise RuntimeError(chunk["error"])
            msg = chunk.get("message") or {}
            token = msg.get("content") or ""
            if token:
                full_parts.append(token)
                if on_token is not None:
                    on_token(token)
            if chunk.get("done"):
                if stats_out is not None:
                    eval_count = int(chunk.get("eval_count") or 0)
                    eval_ns = int(chunk.get("eval_duration") or 0)
                    prompt_count = int(chunk.get("prompt_eval_count") or 0)
                    stats_out["eval_count"] = eval_count
                    stats_out["prompt_eval_count"] = prompt_count
                    stats_out["tok_per_sec"] = round(eval_count / (eval_ns / 1e9), 1) if eval_ns > 0 and eval_count > 0 else None
                break
    return "".join(full_parts)


def extract_model_context_length(show_data: dict[str, Any]) -> int | None:
    """Best-effort extraction of context length from Ollama /api/show response."""
    model_info = show_data.get("model_info") or {}
    for key, val in model_info.items():
        if key.endswith(".context_length") and isinstance(val, int):
            return val
    params_text = show_data.get("parameters") or ""
    for line in params_text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "num_ctx":
            try:
                return int(parts[1])
            except ValueError:
                pass
    return None


def parse_multipart_file(content_type: str, body: bytes) -> tuple[str, bytes] | None:
    """Parse multipart/form-data using stdlib email.parser (Python 3.14 compatible)."""
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
    msg = BytesParser(policy=email_default).parsebytes(raw_msg)
    if not msg.is_multipart():
        return None
    for part in msg.iter_parts():
        filename = part.get_filename()
        if filename:
            payload = part.get_payload(decode=True) or b""
            return filename, payload
    return None


def build_sample_log() -> str:
    """Generate a realistic multi-format portal log sample for instant testing."""
    return """2026-11-28 08:12:01,114 INFO  [main] com.pld.portal.Bootstrap - Starting PLD Portal v4.8.2 on port 8080 (env=production)
2026-11-28 08:12:02,450 INFO  [main] com.pld.portal.db.PoolManager - HikariPool-1 initialized (maxPoolSize=25, minIdle=5)
2026-11-28 08:12:03,012 INFO  [main] com.pld.portal.auth.JwtProvider - Loaded signing key kid=pld-2026-11
2026-11-28 08:15:11,802 INFO  [http-nio-8080-exec-1] com.pld.portal.AccessLog - "GET /api/v1/health HTTP/1.1" 200 18ms ip=10.12.4.15
2026-11-28 08:18:44,219 WARN  [http-nio-8080-exec-4] com.pld.portal.auth.LoginController - Failed login attempt for user='admin_ops' ip=185.44.12.99 reason=INVALID_PASSWORD
2026-11-28 08:18:46,105 WARN  [http-nio-8080-exec-5] com.pld.portal.auth.LoginController - Failed login attempt for user='admin_ops' ip=185.44.12.99 reason=INVALID_PASSWORD
2026-11-28 08:18:47,990 WARN  [http-nio-8080-exec-6] com.pld.portal.auth.LoginController - Failed login attempt for user='root' ip=185.44.12.99 reason=UNKNOWN_USER
2026-11-28 08:19:02,510 INFO  [http-nio-8080-exec-2] com.pld.portal.AccessLog - "GET /api/v1/users/profile HTTP/1.1" 200 42ms ip=10.12.4.88
2026-11-28 08:25:19,334 WARN  [pool-3-thread-2] com.pld.portal.cache.RedisClient - Redis response latency exceeded threshold: 1240ms (key=session:8f2a9c11)
2026-11-28 08:27:04,771 ERROR [http-nio-8080-exec-9] com.pld.portal.orders.InvoiceService - Failed to generate invoice for orderId=ORD-90421
java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms.
\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)
\tat com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:197)
\tat com.pld.portal.orders.InvoiceService.generatePdf(InvoiceService.java:142)
Caused by: org.postgresql.util.PSQLException: Connection to 10.12.8.20:5432 refused. Check that the hostname and port are correct.
\tat org.postgresql.core.v3.ConnectionFactoryImpl.openConnectionImpl(ConnectionFactoryImpl.java:319)
2026-11-28 08:27:05,002 ERROR [http-nio-8080-exec-9] com.pld.portal.AccessLog - "POST /api/v1/invoices/generate HTTP/1.1" 500 30018ms ip=10.12.4.50
2026-11-28 08:27:12,418 ERROR [http-nio-8080-exec-11] com.pld.portal.orders.InvoiceService - Failed to generate invoice for orderId=ORD-90422
java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms.
\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)
\tat com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:197)
\tat com.pld.portal.orders.InvoiceService.generatePdf(InvoiceService.java:142)
2026-11-28 08:27:12,910 ERROR [http-nio-8080-exec-11] com.pld.portal.AccessLog - "POST /api/v1/invoices/generate HTTP/1.1" 503 30004ms ip=10.12.4.51
2026-11-28 08:28:01,120 WARN  [scheduler-1] com.pld.portal.sync.PaymentGatewaySync - Upstream gateway timeout on attempt 1/3 url=https://pay.internal.local/v2/reconcile
2026-11-28 08:28:15,443 INFO  [pool-3-thread-1] com.pld.portal.db.PoolManager - PostgreSQL replica 10.12.8.20:5432 recovered; activeConnections=6
2026-11-28 08:29:10,600 ERROR [http-nio-8080-exec-3] com.pld.portal.upload.DocHandler - Unhandled exception while parsing attachment doc_id=7741
java.lang.OutOfMemoryError: Java heap space
\tat java.base/java.util.Arrays.copyOf(Arrays.java:3512)
\tat com.pld.portal.upload.DocHandler.readAllBytes(DocHandler.java:88)
2026-11-28 08:29:10,615 FATAL [http-nio-8080-exec-3] com.pld.portal.PortalWatchdog - Critical JVM memory pressure detected (heapUsage=98.7%), worker restart triggered!
2026-11-28 08:30:02,004 INFO  [main] com.pld.portal.Bootstrap - PLD Portal worker restarted cleanly in 1.8s
"""


class PortableLogHandler(BaseHTTPRequestHandler):
    """HTTP request handler for static UI, log parsing APIs, and Ollama SSE streaming."""

    server_version = "logAnalysisAI/2.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_body_bytes(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> bytes:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return b""
        try:
            length = int(length_header)
        except ValueError:
            raise ValueError("Invalid Content-Length header")
        if length < 0 or length > max_bytes:
            raise ValueError(f"Payload exceeds limit of {max_bytes // (1024 * 1024)} MB")
        return self.rfile.read(length)

    def _stream_body_to_file(self, dest_path: Path, append: bool = False, max_total_bytes: int = MAX_UPLOAD_BYTES) -> int:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return 0
        try:
            remaining = int(length_header)
        except ValueError:
            raise ValueError("Invalid Content-Length header")
        if remaining < 0 or remaining > max_total_bytes:
            raise ValueError(f"Upload exceeds limit of {max_total_bytes // (1024 * 1024 * 1024)} GB")

        existing_size = dest_path.stat().st_size if (append and dest_path.exists()) else 0
        if existing_size + remaining > max_total_bytes:
            raise ValueError(f"Upload exceeds limit of {max_total_bytes // (1024 * 1024 * 1024)} GB")

        written = 0
        mode = "ab" if append else "wb"
        with open(dest_path, mode) as out:
            while remaining > 0:
                chunk = self.rfile.read(min(STREAM_COPY_CHUNK, remaining))
                if not chunk:
                    raise ValueError("Unexpected end of upload stream")
                out.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
        return written

    def _read_json_body(self) -> dict[str, Any]:
        raw = self._read_body_bytes()
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def _sse_headers(self) -> None:
        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

    def _sse_send(self, event: str, data: dict[str, Any], lock: threading.Lock | None = None) -> None:
        payload = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")
        if lock is not None:
            with lock:
                self.wfile.write(payload)
                self.wfile.flush()
        else:
            self.wfile.write(payload)
            self.wfile.flush()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "version": "2.1.0",
                    "default_ollama_url": self.server.ollama_url,  # type: ignore[attr-defined]
                    "python_version": sys.version.split()[0],
                },
            )
            return

        if path == "/api/ollama/tags":
            try:
                base_url = normalize_ollama_url(query.get("url", [self.server.ollama_url])[0])  # type: ignore[attr-defined]
                data = ollama_request_json(base_url, "/api/tags", timeout=8)
                models = data.get("models") or []
                ps_models = fetch_ollama_ps(base_url, timeout=3)
                self._send_json(HTTPStatus.OK, {"ok": True, "url": base_url, "models": models, "ps": ps_models})
            except urllib.error.URLError as exc:
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {"ok": False, "error": f"Cannot reach Ollama: {exc.reason}"},
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
            return

        if path == "/api/ollama/ps":
            try:
                base_url = normalize_ollama_url(query.get("url", [self.server.ollama_url])[0])  # type: ignore[attr-defined]
                self._send_json(HTTPStatus.OK, {"ok": True, "models": fetch_ollama_ps(base_url, timeout=5)})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
            return

        if path == "/api/log/lines":
            log_id = (query.get("log_id", [""])[0] or "").strip()
            parsed_log = get_parsed_log(log_id)
            if not parsed_log:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Log session not found. Please upload the log again."})
                return
            level = query.get("level", ["ALL"])[0]
            q = query.get("q", [""])[0]
            use_regex = query.get("regex", ["0"])[0] in ("1", "true", "yes")
            try:
                offset = max(0, int(query.get("offset", ["0"])[0]))
                limit = min(500, max(1, int(query.get("limit", ["200"])[0])))
            except ValueError:
                offset, limit = 0, 200
            result = filter_parsed_log(parsed_log, level=level, query=q, use_regex=use_regex, offset=offset, limit=limit)
            self._send_json(HTTPStatus.OK, result)
            return

        if path == "/api/log/sample":
            sample_text = build_sample_log()
            self._send_json(HTTPStatus.OK, {"filename": "pld-portal-sample.log", "content": sample_text})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/ollama/show":
            try:
                body = self._read_json_body()
                base_url = normalize_ollama_url(body.get("ollama_url") or self.server.ollama_url)  # type: ignore[attr-defined]
                model = (body.get("model") or "").strip()
                if not model:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing model name"})
                    return
                info = ollama_request_json(base_url, "/api/show", {"model": model}, timeout=12)
                ctx_len = extract_model_context_length(info)
                details = info.get("details") or {}
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "model": model,
                        "context_length": ctx_len,
                        "details": details,
                    },
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
            return

        if path == "/api/log/analyze-static":
            self._handle_static_upload()
            return

        if path == "/api/log/upload/init":
            self._handle_upload_init()
            return

        if path == "/api/log/upload/chunk":
            self._handle_upload_chunk(parsed.query)
            return

        if path == "/api/log/upload/finish":
            self._handle_upload_finish()
            return

        if path == "/api/log/ai-analyze":
            self._handle_ai_analyze()
            return

        if path == "/api/log/chat":
            self._handle_log_chat()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        safe_path = (WEB_DIR / rel).resolve()
        try:
            safe_path.relative_to(WEB_DIR.resolve())
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return

        if not safe_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
            return

        ctype, _ = mimetypes.guess_type(str(safe_path))
        if safe_path.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif safe_path.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif safe_path.suffix == ".html":
            ctype = "text/html; charset=utf-8"
        elif not ctype:
            ctype = "application/octet-stream"

        data = safe_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _finalize_parsed_summary(self, parsed_log: ParsedLog, parse_started_at: float) -> dict[str, Any]:
        smart_chunks = build_smart_digest(parsed_log, max_chars=24000, errors_only=False)
        err_chunks = build_smart_digest(parsed_log, max_chars=24000, errors_only=True)
        parsed_log.summary["parse_ms"] = round((time.time() - parse_started_at) * 1000, 1)
        parsed_log.summary["smart_digest_chars"] = sum(c["char_count"] for c in smart_chunks)
        parsed_log.summary["smart_digest_chunks"] = len(smart_chunks)
        parsed_log.summary["errors_digest_chunks"] = len(err_chunks)
        return parsed_log.summary

    def _handle_upload_init(self) -> None:
        try:
            body = self._read_json_body()
            filename = Path((body.get("filename") or "uploaded.log").strip() or "uploaded.log").name
            size_bytes = int(body.get("size_bytes") or 0)
            if size_bytes < 0 or size_bytes > MAX_UPLOAD_BYTES:
                raise ValueError(f"File exceeds limit of {MAX_UPLOAD_BYTES // (1024 * 1024 * 1024)} GB")
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        upload_id = uuid.uuid4().hex[:16]
        fd, tmp_name = tempfile.mkstemp(prefix=f"logai_{upload_id}_", suffix=".log")
        os.close(fd)
        with UPLOAD_SESSIONS_LOCK:
            UPLOAD_SESSIONS[upload_id] = {
                "upload_id": upload_id,
                "filename": filename,
                "expected_bytes": size_bytes,
                "received_bytes": 0,
                "path": tmp_name,
                "created_at": time.time(),
            }
        self._send_json(HTTPStatus.OK, {"ok": True, "upload_id": upload_id})

    def _handle_upload_chunk(self, raw_query: str) -> None:
        query = urllib.parse.parse_qs(raw_query)
        upload_id = (query.get("upload_id", [""])[0] or "").strip()
        with UPLOAD_SESSIONS_LOCK:
            sess = UPLOAD_SESSIONS.get(upload_id)
        if not sess:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Upload session not found."})
            return

        tmp_path = Path(sess["path"])
        try:
            written = self._stream_body_to_file(tmp_path, append=True, max_total_bytes=MAX_UPLOAD_BYTES)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        with UPLOAD_SESSIONS_LOCK:
            sess["received_bytes"] += written
            total_received = sess["received_bytes"]
        self._send_json(HTTPStatus.OK, {"ok": True, "received_bytes": total_received})

    def _handle_upload_finish(self) -> None:
        try:
            body = self._read_json_body()
            upload_id = (body.get("upload_id") or "").strip()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid request: {exc}"})
            return

        with UPLOAD_SESSIONS_LOCK:
            sess = UPLOAD_SESSIONS.pop(upload_id, None)
        if not sess:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Upload session not found."})
            return

        tmp_path = Path(sess["path"])
        if not tmp_path.is_file() or tmp_path.stat().st_size == 0:
            tmp_path.unlink(missing_ok=True)
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Log file is empty."})
            return

        size_bytes = tmp_path.stat().st_size
        self._sse_headers()
        sse_lock = threading.Lock()
        t0 = time.time()
        last_sent_pct = -1

        def on_progress(bytes_read: int, total_bytes: int) -> None:
            nonlocal last_sent_pct
            pct = min(99, int((bytes_read / max(1, total_bytes)) * 100))
            if pct != last_sent_pct:
                last_sent_pct = pct
                self._sse_send(
                    "progress",
                    {"phase": "parsing", "percent": pct, "bytes_read": bytes_read, "total_bytes": total_bytes},
                    lock=sse_lock,
                )

        try:
            log_id = uuid.uuid4().hex[:12]
            parsed_log = parse_log_file(
                log_id=log_id,
                filename=sess["filename"],
                file_path=tmp_path,
                size_bytes=size_bytes,
                owns_file=True,
                progress_cb=on_progress,
            )
            store_parsed_log(parsed_log)
            summary = self._finalize_parsed_summary(parsed_log, t0)
            self._sse_send("done", {"ok": True, "summary": summary}, lock=sse_lock)
        except (BrokenPipeError, ConnectionResetError):
            tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            tmp_path.unlink(missing_ok=True)
            try:
                self._sse_send("error", {"error": str(exc)}, lock=sse_lock)
            except Exception:
                pass

    def _handle_static_upload(self) -> None:
        content_type = self.headers.get("Content-Type", "")
        filename = urllib.parse.unquote(self.headers.get("X-Filename", "uploaded.log")).strip() or "uploaded.log"

        if "application/json" in content_type:
            try:
                body = self._read_body_bytes(max_bytes=MAX_JSON_BODY_BYTES)
                data = json.loads(body.decode("utf-8"))
                filename = (data.get("filename") or filename).strip() or "pasted.log"
                text = data.get("content") or ""
                raw_bytes = text.encode("utf-8")
                encoding = "utf-8"
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON payload: {exc}"})
                return

            if not text.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Log file is empty."})
                return

            t0 = time.time()
            log_id = uuid.uuid4().hex[:12]
            parsed_log = parse_log_text(
                log_id=log_id,
                filename=Path(filename).name,
                raw_text=text,
                size_bytes=len(raw_bytes),
                encoding=encoding,
            )
            store_parsed_log(parsed_log)
            summary = self._finalize_parsed_summary(parsed_log, t0)
            self._send_json(HTTPStatus.OK, {"ok": True, "summary": summary})
            return

        if "multipart/form-data" in content_type:
            try:
                body = self._read_body_bytes(max_bytes=MAX_JSON_BODY_BYTES)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            parsed_part = parse_multipart_file(content_type, body)
            if not parsed_part:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No file field found in multipart upload"})
                return
            filename, raw_bytes = parsed_part
            fd, tmp_name = tempfile.mkstemp(prefix="logai_mp_", suffix=".log")
            os.close(fd)
            tmp_path = Path(tmp_name)
            tmp_path.write_bytes(raw_bytes)
        else:
            fd, tmp_name = tempfile.mkstemp(prefix="logai_raw_", suffix=".log")
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                self._stream_body_to_file(tmp_path, append=False, max_total_bytes=MAX_UPLOAD_BYTES)
            except ValueError as exc:
                tmp_path.unlink(missing_ok=True)
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

        if not tmp_path.is_file() or tmp_path.stat().st_size == 0:
            tmp_path.unlink(missing_ok=True)
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Log file is empty."})
            return

        t0 = time.time()
        log_id = uuid.uuid4().hex[:12]
        parsed_log = parse_log_file(
            log_id=log_id,
            filename=Path(filename).name,
            file_path=tmp_path,
            size_bytes=tmp_path.stat().st_size,
            owns_file=True,
        )
        store_parsed_log(parsed_log)
        summary = self._finalize_parsed_summary(parsed_log, t0)
        self._send_json(HTTPStatus.OK, {"ok": True, "summary": summary})

    def _handle_ai_analyze(self) -> None:
        try:
            body = self._read_json_body()
            log_id = (body.get("log_id") or "").strip()
            model = (body.get("model") or "").strip()
            ollama_url = normalize_ollama_url(body.get("ollama_url") or self.server.ollama_url)  # type: ignore[attr-defined]
            preset = (body.get("preset") or "comprehensive").strip()
            strategy = (body.get("strategy") or "smart").strip().lower()
            if strategy not in ("smart", "errors_only", "exhaustive"):
                strategy = "smart"
            custom_prompt = (body.get("custom_prompt") or "").strip()
            lang = "en" if body.get("lang") == "en" else "fa"
            chunk_chars = max(4000, min(80000, int(body.get("chunk_chars") or 16000)))
            num_ctx = max(2048, min(131072, int(body.get("num_ctx") or 8192)))
            parallel_workers = max(1, min(4, int(body.get("parallel_workers") or 1)))
            temperature = float(body.get("temperature") if body.get("temperature") is not None else 0.2)
            think = bool(body.get("think", False))
            use_gpu = bool(body.get("use_gpu", True))
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid request: {exc}"})
            return

        parsed_log = get_parsed_log(log_id)
        if not parsed_log:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Log session not found. Please upload the log again."})
            return
        if not model:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please select an Ollama model."})
            return

        task_instruction = custom_prompt or ANALYSIS_PRESETS.get(preset, ANALYSIS_PRESETS["comprehensive"])[lang]
        summary_text = format_summary_for_llm(parsed_log)

        if strategy == "exhaustive":
            if parsed_log.file_path is None:
                chunks = chunk_log_entries(parsed_log.entries, max_chars=chunk_chars)
            else:
                chunks = list(iter_exhaustive_chunks(parsed_log, max_chars=chunk_chars))
        elif strategy == "errors_only":
            chunks = build_smart_digest(parsed_log, max_chars=chunk_chars, errors_only=True)
            if not chunks:
                chunks = build_smart_digest(parsed_log, max_chars=chunk_chars, errors_only=False)
            if not chunks:
                chunks = list(iter_exhaustive_chunks(parsed_log, max_chars=chunk_chars))[:1]
        else:
            # Default: Smart lossless full-log diagnostic digest
            if parsed_log.summary["char_count"] <= chunk_chars:
                chunks = list(iter_exhaustive_chunks(parsed_log, max_chars=chunk_chars))
            else:
                chunks = build_smart_digest(parsed_log, max_chars=chunk_chars, errors_only=False)

        analyzed_chars = sum(c["char_count"] for c in chunks)
        ollama_options: dict[str, Any] = {"num_ctx": num_ctx, "temperature": temperature}
        if use_gpu:
            ollama_options["num_gpu"] = 999
        map_options: dict[str, Any] = dict(ollama_options, num_predict=450)
        llm_stats: dict[str, Any] = {}

        lang_directive = (
            "Respond entirely in clear, natural Persian (فارسی), keeping technical identifiers, error codes, stack traces, and line numbers (e.g. L42) in English/original form."
            if lang == "fa"
            else "Respond in clear, concise technical English, citing exact line numbers (e.g. L42) and timestamps."
        )

        self._sse_headers()
        sse_lock = threading.Lock()
        abort_event = threading.Event()
        started_at = time.time()

        try:
            total_chunks = len(chunks)
            self._sse_send(
                "init",
                {
                    "mode": "direct" if total_chunks == 1 else "map_reduce",
                    "strategy": strategy,
                    "total_chunks": total_chunks,
                    "total_lines": parsed_log.summary["total_lines"],
                    "original_chars": parsed_log.summary["char_count"],
                    "analyzed_chars": analyzed_chars,
                    "model": model,
                },
                lock=sse_lock,
            )

            if total_chunks == 1:
                self._sse_send(
                    "phase",
                    {"phase": "direct", "message": "Analyzing complete log digest in one fast pass..."},
                    lock=sse_lock,
                )
                system_msg = (
                    "You are a senior SRE / software diagnostics engineer analyzing a complete log file. "
                    "Base every claim strictly on the provided 100% deterministic summary and diagnostic log content. "
                    "Never invent line numbers or events that are not present. "
                    + lang_directive
                )
                content_label = (
                    "COMPLETE LOG CONTENT"
                    if analyzed_chars >= parsed_log.summary["char_count"] * 0.9
                    else "SMART DEDUPLICATED FULL-LOG DIGEST (100% of unique errors, warnings, stack traces & milestones)"
                )
                user_msg = (
                    f"=== 100% FULL-LOG DETERMINISTIC SUMMARY ===\n{summary_text}\n\n"
                    f"=== {content_label} (Lines {chunks[0]['start_line']}-{chunks[0]['end_line']}) ===\n"
                    f"{chunks[0]['text']}\n\n"
                    f"=== TASK ===\n{task_instruction}"
                )
                final_report = ollama_chat_stream(
                    ollama_url,
                    model,
                    [{"role": "system", "content": system_msg}, {"role": "user", "content": user_msg}],
                    options=ollama_options,
                    think=think,
                    abort_event=abort_event,
                    stats_out=llm_stats,
                    on_token=lambda tok: self._sse_send("token", {"token": tok}, lock=sse_lock),
                )
            else:
                # Parallel / fast Map phase with bounded per-chunk output tokens
                map_system = (
                    "You are analyzing one slice of a larger log file. Extract ONLY concrete technical facts in concise bullet points: "
                    "errors, exceptions, warnings, anomalies, suspicious IPs/requests, latency spikes, and exact line numbers (e.g., L120). "
                    "Be brief and dense."
                )

                results_by_idx: dict[int, str] = {}
                completed_count = 0
                count_lock = threading.Lock()

                def process_chunk(chunk: dict[str, Any]) -> tuple[int, str]:
                    nonlocal completed_count
                    if abort_event.is_set():
                        return chunk["index"], ""
                    idx = chunk["index"]
                    self._sse_send(
                        "chunk_start",
                        {
                            "index": idx,
                            "total": total_chunks,
                            "start_line": chunk["start_line"],
                            "end_line": chunk["end_line"],
                            "error_count": chunk["error_count"] + chunk["fatal_count"],
                            "warn_count": chunk["warn_count"],
                        },
                        lock=sse_lock,
                    )
                    map_user = (
                        f"Task focus: {task_instruction}\n\n"
                        f"Slice {idx}/{total_chunks} (Lines {chunk['start_line']}-{chunk['end_line']}, "
                        f"FATAL={chunk['fatal_count']}, ERROR={chunk['error_count']}, WARN={chunk['warn_count']}):\n"
                        f"{chunk['text']}\n\n"
                        "Key findings with line numbers (concise bullets):"
                    )
                    note = ollama_chat_stream(
                        ollama_url,
                        model,
                        [{"role": "system", "content": map_system}, {"role": "user", "content": map_user}],
                        options=map_options,
                        think=think,
                        abort_event=abort_event,
                    )
                    with count_lock:
                        completed_count += 1
                        done_now = completed_count
                    self._sse_send(
                        "chunk_done",
                        {
                            "index": idx,
                            "completed": done_now,
                            "total": total_chunks,
                            "start_line": chunk["start_line"],
                            "end_line": chunk["end_line"],
                            "note_preview": note.strip()[:500],
                        },
                        lock=sse_lock,
                    )
                    return idx, f"--- Slice {idx}/{total_chunks} (Lines {chunk['start_line']}-{chunk['end_line']}) ---\n{note.strip()}"

                workers = 1 if total_chunks <= 2 else parallel_workers
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [pool.submit(process_chunk, c) for c in chunks]
                    for fut in concurrent.futures.as_completed(futures):
                        idx, formatted_note = fut.result()
                        if formatted_note:
                            results_by_idx[idx] = formatted_note

                chunk_notes = [results_by_idx[i] for i in sorted(results_by_idx)]

                self._sse_send("phase", {"phase": "reduce", "message": "Synthesizing final full-log report..."}, lock=sse_lock)
                reduce_system = (
                    "You are a principal SRE / systems engineer producing the final unified log analysis report. "
                    "You have BOTH exact deterministic statistics computed over 100% of the log AND findings across all slices. "
                    "Cross-reference them accurately, avoid inventing facts, cite exact line numbers and timestamps, and "
                    + lang_directive
                )
                combined_notes = "\n\n".join(chunk_notes)
                max_reduce_notes = max(8000, num_ctx * 2)
                if len(combined_notes) > max_reduce_notes:
                    combined_notes = combined_notes[:max_reduce_notes] + "\n...[additional slice notes truncated to fit context]"

                reduce_user = (
                    f"=== FULL-LOG DETERMINISTIC SUMMARY (100% of lines) ===\n{summary_text}\n\n"
                    f"=== SLICE FINDINGS ({total_chunks} slices) ===\n{combined_notes}\n\n"
                    f"=== FINAL REPORT TASK ===\n{task_instruction}"
                )
                final_report = ollama_chat_stream(
                    ollama_url,
                    model,
                    [{"role": "system", "content": reduce_system}, {"role": "user", "content": reduce_user}],
                    options=ollama_options,
                    think=think,
                    abort_event=abort_event,
                    stats_out=llm_stats,
                    on_token=lambda tok: self._sse_send("token", {"token": tok}, lock=sse_lock),
                )

            elapsed = round(time.time() - started_at, 2)
            ps_models = fetch_ollama_ps(ollama_url, timeout=3)
            active_ps = next((m for m in ps_models if m.get("name") == model), ps_models[0] if ps_models else None)
            self._sse_send(
                "done",
                {
                    "elapsed_sec": elapsed,
                    "report_length": len(final_report),
                    "tok_per_sec": llm_stats.get("tok_per_sec"),
                    "gpu_percent": active_ps.get("gpu_percent") if active_ps else None,
                    "ps": ps_models,
                },
                lock=sse_lock,
            )

        except (BrokenPipeError, ConnectionResetError):
            abort_event.set()
            return
        except urllib.error.URLError as exc:
            abort_event.set()
            try:
                self._sse_send("error", {"error": f"Ollama connection error: {exc.reason}"}, lock=sse_lock)
            except Exception:
                pass
        except Exception as exc:
            abort_event.set()
            try:
                self._sse_send("error", {"error": str(exc)}, lock=sse_lock)
            except Exception:
                pass

    def _handle_log_chat(self) -> None:
        try:
            body = self._read_json_body()
            log_id = (body.get("log_id") or "").strip()
            model = (body.get("model") or "").strip()
            ollama_url = normalize_ollama_url(body.get("ollama_url") or self.server.ollama_url)  # type: ignore[attr-defined]
            question = (body.get("question") or "").strip()
            history = body.get("history") or []
            lang = "en" if body.get("lang") == "en" else "fa"
            num_ctx = max(2048, min(131072, int(body.get("num_ctx") or 8192)))
            think = bool(body.get("think", False))
            use_gpu = bool(body.get("use_gpu", True))
            analysis_context = (body.get("analysis_context") or "").strip()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid request: {exc}"})
            return

        parsed_log = get_parsed_log(log_id)
        if not parsed_log:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Log session not found. Please upload the log again."})
            return
        if not model or not question:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Model and question are required."})
            return

        summary_text = format_summary_for_llm(parsed_log)
        excerpts = search_relevant_excerpts(parsed_log, question, max_chars=9000)

        lang_directive = (
            "Answer in clear Persian (فارسی), keeping technical terms, paths, and line numbers (e.g. L42) intact."
            if lang == "fa"
            else "Answer in clear technical English, citing exact line numbers (e.g. L42)."
        )

        system_msg = (
            "You are a helpful log analysis assistant answering follow-up questions about an uploaded log file. "
            "Use ONLY evidence from the full-log summary, prior analysis, and retrieved log excerpts below. "
            "If something is not present in the log evidence, state that clearly. "
            + lang_directive
        )

        context_block = (
            f"=== FULL-LOG SUMMARY ===\n{summary_text}\n\n"
            + (f"=== PREVIOUS REPORT EXCERPT ===\n{analysis_context[:3000]}\n\n" if analysis_context else "")
            + f"=== RELEVANT LOG LINES FOR THIS QUESTION ===\n{excerpts}"
        )

        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_msg},
            {"role": "user", "content": f"Context for answering questions about {parsed_log.filename}:\n{context_block}"},
            {"role": "assistant", "content": "Understood. I have reviewed the full-log summary and relevant excerpts. Ask your question."},
        ]

        for turn in history[-8:]:
            role = turn.get("role")
            content = (turn.get("content") or "").strip()
            if role in ("user", "assistant") and content:
                messages.append({"role": role, "content": content})

        messages.append({"role": "user", "content": question})

        self._sse_headers()
        try:
            chat_options: dict[str, Any] = {"num_ctx": num_ctx, "temperature": 0.2}
            if use_gpu:
                chat_options["num_gpu"] = 999
            ollama_chat_stream(
                ollama_url,
                model,
                messages,
                options=chat_options,
                think=think,
                on_token=lambda tok: self._sse_send("token", {"token": tok}),
            )
            self._sse_send("done", {"ok": True})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:
            try:
                self._sse_send("error", {"error": str(exc)})
            except Exception:
                pass


def _is_port_free(host: str, port: int) -> bool:
    """Check whether host:port can be bound cleanly without connecting to an existing server."""
    bind_host = "127.0.0.1" if host == "0.0.0.0" else host
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined]
        try:
            s.bind((bind_host, port))
            return True
        except OSError:
            return False


def find_available_port(host: str, preferred_port: int) -> int:
    """Return preferred_port (or the next free port in range) if available."""
    for candidate in range(preferred_port, preferred_port + 15):
        if _is_port_free(host, candidate):
            return candidate
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def main() -> None:
    parser = argparse.ArgumentParser(description="logAnalysisAI — Portable Ollama Full-Log Analyzer Web App")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Preferred HTTP port (default: 8000)")
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL, help=f"Local Ollama URL (default: {DEFAULT_OLLAMA_URL})")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the web browser")
    args = parser.parse_args()

    if not WEB_DIR.is_dir():
        print(f"Error: web assets directory not found at {WEB_DIR}", file=sys.stderr)
        sys.exit(1)

    port = find_available_port(args.host, args.port)
    ollama_url = normalize_ollama_url(args.ollama_url)

    server = ThreadingHTTPServer((args.host, port), PortableLogHandler)
    server.ollama_url = ollama_url  # type: ignore[attr-defined]

    app_url = f"http://{args.host}:{port}/"
    print("============================================================")
    print("  logAnalysisAI v2.1.0 — Portable Ollama Full-Log Analyzer")
    if port != args.port:
        print(f"  [!] Port {args.port} is currently in use; switched to {port}.")
    print(f"  Web UI    : {app_url}")
    print(f"  Ollama URL: {ollama_url}")
    print("  Press Ctrl+C to stop.")
    print("============================================================")

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(app_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
