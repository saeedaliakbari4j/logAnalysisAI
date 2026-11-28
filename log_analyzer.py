"""Fast deterministic full-log parser, semantic compactor, chunker, and search engine.

Uses only the Python standard library so the project remains 100% portable.
"""

from __future__ import annotations

import heapq
import os
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

# Common timestamp patterns at or near the start of log lines
TIMESTAMP_PATTERNS = [
    re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\b"),
    re.compile(r"\b(\d{2,4}/\d{2}/\d{2,4}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\b"),
    re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]"),
    re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"),
]

TIMESTAMP_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\b"
    r"|\b(\d{2,4}/\d{2}/\d{2,4}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\b"
    r"|\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]"
    r"|^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"
)

# Primary explicit log level tokens (checked first so "WARN ... Failed login" stays WARN)
EXPLICIT_LEVEL_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("FATAL", re.compile(r"(?:^|[\s\[|:(])(FATAL|CRITICAL|CRIT|PANIC|EMERGENCY|EMERG)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("ERROR", re.compile(r"(?:^|[\s\[|:(])(ERROR|ERR|SEVERE)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("WARN", re.compile(r"(?:^|[\s\[|:(])(WARN|WARNING)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("INFO", re.compile(r"(?:^|[\s\[|:(])(INFO|INFORMATION|NOTICE)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("DEBUG", re.compile(r"(?:^|[\s\[|:(])(DEBUG|DBG)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("TRACE", re.compile(r"(?:^|[\s\[|:(])(TRACE|VERBOSE)(?:$|[\s\]|):,])", re.IGNORECASE)),
]

LEVEL_TOKEN_MAP = {
    "FATAL": "FATAL",
    "CRITICAL": "FATAL",
    "CRIT": "FATAL",
    "PANIC": "FATAL",
    "EMERGENCY": "FATAL",
    "EMERG": "FATAL",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "WARN": "WARN",
    "WARNING": "WARN",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "NOTICE": "INFO",
    "DEBUG": "DEBUG",
    "DBG": "DEBUG",
    "TRACE": "TRACE",
    "VERBOSE": "TRACE",
}

COMBINED_EXPLICIT_LEVEL_RE = re.compile(
    r"(?:^|[\s\[|:(])("
    r"FATAL|CRITICAL|CRIT|PANIC|EMERGENCY|EMERG|"
    r"ERROR|ERR|SEVERE|"
    r"WARN|WARNING|"
    r"INFO|INFORMATION|NOTICE|"
    r"DEBUG|DBG|"
    r"TRACE|VERBOSE"
    r")(?:$|[\s\]|):,])",
    re.IGNORECASE,
)
TAIL_ERROR_LEVEL_RE = re.compile(
    r"(?:^|[\s\[|:(])(FATAL|CRITICAL|CRIT|PANIC|EMERGENCY|EMERG|ERROR|ERR|SEVERE|WARN|WARNING)(?:$|[\s\]|):,])",
    re.IGNORECASE,
)

INDEX_STRIDE = 256
MAX_TRACKED_SIGNATURES = 2000
MAX_DIGEST_SIGNATURES = 400
MAX_DIGEST_MILESTONES = 150

# Secondary error keywords used ONLY when no explicit log level token was found
FALLBACK_ERROR_RE = re.compile(r"\b(FAIL|FAILED|EXCEPTION|TRACEBACK)\b", re.IGNORECASE)

# Lifecycle / milestone indicators worth preserving in Smart Digest
MILESTONE_RE = re.compile(
    r"\b(started|starting|shutdown|shutting down|restarted|restart|oom|outofmemory|killed|listening on|connected|recovered|deadlock|circuit.?breaker)\b",
    re.IGNORECASE,
)

# Stack trace / continuation indicators
STACK_CONTINUATION_RE = re.compile(
    r"^(?:\s+(?:at\s+|in\s+|from\s+|\.\.\.\s*\d+\s+more|File\s+\")|Caused by:|Traceback \(most recent call last\):|[A-Za-z_][\w$.]*(?:Exception|Error|Throwable)\s*:|\s*\^|\s*\|)"
)

# HTTP status code in access/portal logs
HTTP_STATUS_RE = re.compile(
    r'(?:"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^\s"]+)[^"]*"\s+(\d{3})\b|\b(?:status|code|http)[=:\s]+([1-5]\d{2})\b)',
    re.IGNORECASE,
)

# Normalization patterns for grouping recurring error signatures
RE_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
RE_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
RE_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
RE_QUOTED = re.compile(r"'[^']{1,80}'|\"[^\"]{1,80}\"")
RE_NUM = re.compile(r"\b\d+\b")
RE_WS = re.compile(r"\s+")


def decode_log_bytes(raw: bytes) -> tuple[str, str]:
    """Decode raw bytes into text using common encodings with safe fallback."""
    for enc in ("utf-8-sig", "utf-8", "cp1256", "cp1252", "latin-1"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def detect_file_encoding(file_path: Path) -> str:
    """Detect text encoding by inspecting the leading bytes of a log file."""
    with open(file_path, "rb") as f:
        sample = f.read(262144)
    if sample.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    for enc in ("utf-8", "cp1256", "cp1252", "latin-1"):
        # Trim up to 3 trailing bytes in case sample cut mid-UTF8 sequence
        for trim in (0, 1, 2, 3):
            chunk = sample[:-trim] if trim and len(sample) > trim else sample
            try:
                chunk.decode(enc)
                return enc
            except UnicodeDecodeError:
                continue
    return "utf-8"


def is_stack_continuation(line: str) -> bool:
    """Fast check for stack trace or multi-line exception continuation lines."""
    if not line:
        return False
    first = line[0]
    if first in (" ", "\t") or first in ("C", "T") or "Exception" in line or "Error" in line or "Throwable" in line:
        return bool(STACK_CONTINUATION_RE.match(line))
    return False


def extract_timestamp(line: str) -> str | None:
    """Extract the first recognizable timestamp string from a log line."""
    if not line:
        return None
    m = TIMESTAMP_RE.search(line[:140])
    if m:
        return m.group(1) or m.group(2) or m.group(3) or m.group(4)
    return None


def detect_level(line: str) -> str:
    """Classify the log severity level of a single line quickly."""
    head = line[:200]
    m = COMBINED_EXPLICIT_LEVEL_RE.search(head)
    if m:
        return LEVEL_TOKEN_MAP[m.group(1).upper()]
    if len(line) > 200:
        tm = TAIL_ERROR_LEVEL_RE.search(line)
        if tm:
            return LEVEL_TOKEN_MAP[tm.group(1).upper()]
    head_400 = line[:400]
    low = head_400.lower()
    if ("fail" in low or "exception" in low or "traceback" in low) and FALLBACK_ERROR_RE.search(head_400):
        return "ERROR"
    return "OTHER"


def normalize_signature(line: str) -> str:
    """Normalize a log line into a reusable pattern signature for grouping."""
    text = line.strip()[:300]
    for pat in TIMESTAMP_PATTERNS:
        text = pat.sub("<TS>", text)
    text = RE_UUID.sub("<UUID>", text)
    text = RE_IP.sub("<IP>", text)
    text = RE_HEX.sub("<HEX>", text)
    text = RE_QUOTED.sub("<STR>", text)
    text = RE_NUM.sub("<N>", text)
    text = RE_WS.sub(" ", text)
    return text[:180]


@dataclass(slots=True)
class LogEntry:
    """A single line from the log file with parsed metadata."""

    line_no: int
    raw: str
    level: str
    timestamp: str | None
    is_continuation: bool = False


@dataclass
class ParsedLog:
    """Complete parsed representation and statistics of an uploaded log file."""

    log_id: str
    filename: str
    encoding: str
    size_bytes: int
    raw_text: str = ""
    entries: list[LogEntry] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    file_path: Path | None = None
    owns_file: bool = False
    line_offsets: list[int] = field(default_factory=list)
    smart_digest_entries: list[LogEntry] | None = None
    errors_digest_entries: list[LogEntry] | None = None

    def close(self) -> None:
        """Delete temporary backing file if owned by this ParsedLog."""
        if self.owns_file and self.file_path is not None:
            try:
                self.file_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.owns_file = False


def parse_log_text(log_id: str, filename: str, raw_text: str, size_bytes: int, encoding: str = "utf-8") -> ParsedLog:
    """Parse every line of a log file and compute deterministic full-log analytics."""
    lines = raw_text.splitlines()
    entries: list[LogEntry] = []
    append_entry = entries.append

    level_counts: Counter[str] = Counter()
    http_status_counts: Counter[str] = Counter()
    error_endpoints: Counter[str] = Counter()
    groups: dict[str, dict[str, Any]] = {}
    active_stack_group: dict[str, Any] | None = None

    first_ts: str | None = None
    last_ts: str | None = None
    prev_level = "OTHER"

    for idx, line in enumerate(lines, start=1):
        is_cont = is_stack_continuation(line)
        ts = None if is_cont else extract_timestamp(line)
        if ts:
            if first_ts is None:
                first_ts = ts
            last_ts = ts

        level = detect_level(line)
        if level == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
            effective_level = prev_level
        else:
            effective_level = level
            if not is_cont:
                prev_level = level

        append_entry(
            LogEntry(
                line_no=idx,
                raw=line,
                level=effective_level,
                timestamp=ts,
                is_continuation=is_cont,
            )
        )

        if not is_cont:
            level_counts[effective_level] += 1

        # Quick pre-check before running HTTP regex across normal lines
        if not is_cont and ('" ' in line or "status" in line.lower() or "http" in line.lower()):
            http_m = HTTP_STATUS_RE.search(line)
            if http_m:
                endpoint = http_m.group(1)
                status = http_m.group(2) or http_m.group(3)
                if status:
                    http_status_counts[status] += 1
                    if status.startswith(("4", "5")) and endpoint:
                        error_endpoints[f"{status} {endpoint}"] += 1

        if not is_cont and effective_level in ("FATAL", "ERROR", "WARN"):
            sig = normalize_signature(line)
            g = groups.get(sig)
            if g is None:
                g = {
                    "signature": sig,
                    "level": effective_level,
                    "count": 0,
                    "first_line": idx,
                    "last_line": idx,
                    "first_ts": ts,
                    "last_ts": ts,
                    "sample": line[:500],
                    "sample_stack": [],
                }
                groups[sig] = g
                active_stack_group = g
            else:
                active_stack_group = None
            g["count"] += 1
            g["last_line"] = idx
            if ts:
                g["last_ts"] = ts
        elif is_cont and active_stack_group is not None:
            if len(active_stack_group["sample_stack"]) < 10:
                active_stack_group["sample_stack"].append(line[:350])
        else:
            active_stack_group = None

    severity_rank = {"FATAL": 0, "ERROR": 1, "WARN": 2}
    top_issues = sorted(
        groups.values(),
        key=lambda x: (severity_rank.get(x["level"], 9), -x["count"], x["first_line"]),
    )[:50]
    buckets = _build_timeline_buckets_from_entries(entries)
    summary = {
        "log_id": log_id,
        "filename": filename,
        "encoding": encoding,
        "size_bytes": size_bytes,
        "total_lines": len(entries),
        "char_count": len(raw_text),
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "levels": {
            "FATAL": level_counts.get("FATAL", 0),
            "ERROR": level_counts.get("ERROR", 0),
            "WARN": level_counts.get("WARN", 0),
            "INFO": level_counts.get("INFO", 0),
            "DEBUG": level_counts.get("DEBUG", 0),
            "TRACE": level_counts.get("TRACE", 0),
            "OTHER": level_counts.get("OTHER", 0),
        },
        "unique_issue_patterns": len(groups),
        "top_issues": top_issues,
        "http_statuses": dict(http_status_counts.most_common(20)),
        "top_http_errors": [{"endpoint": k, "count": v} for k, v in error_endpoints.most_common(15)],
        "timeline_buckets": buckets,
    }
    return ParsedLog(
        log_id=log_id,
        filename=filename,
        encoding=encoding,
        size_bytes=size_bytes,
        raw_text=raw_text,
        entries=entries,
        summary=summary,
    )


def _build_timeline_buckets_from_entries(entries: list[LogEntry]) -> list[dict[str, Any]]:
    total_lines = len(entries)
    num_buckets = min(24, max(1, total_lines))
    bucket_size = max(1, (total_lines + num_buckets - 1) // num_buckets)
    buckets: list[dict[str, Any]] = []
    for b_idx in range(0, total_lines, bucket_size):
        slice_entries = entries[b_idx : b_idx + bucket_size]
        b_counts = Counter(e.level for e in slice_entries if not e.is_continuation)
        b_first_ts = next((e.timestamp for e in slice_entries if e.timestamp), None)
        b_last_ts = next((e.timestamp for e in reversed(slice_entries) if e.timestamp), None)
        buckets.append(
            {
                "start_line": slice_entries[0].line_no,
                "end_line": slice_entries[-1].line_no,
                "total": len(slice_entries),
                "fatal": b_counts.get("FATAL", 0),
                "error": b_counts.get("ERROR", 0),
                "warn": b_counts.get("WARN", 0),
                "info": b_counts.get("INFO", 0),
                "start_ts": b_first_ts,
                "end_ts": b_last_ts,
            }
        )
    return buckets


def _collapse_mini_buckets(mini_buckets: list[dict[str, Any]], target_count: int = 24) -> list[dict[str, Any]]:
    """Collapse streaming mini-buckets into <= 24 evenly distributed timeline buckets."""
    if not mini_buckets:
        return []
    n = len(mini_buckets)
    num_out = min(target_count, n)
    out: list[dict[str, Any]] = []
    for i in range(num_out):
        lo = (i * n) // num_out
        hi = ((i + 1) * n) // num_out
        part = mini_buckets[lo:hi]
        start_ts = next((b["start_ts"] for b in part if b["start_ts"]), None)
        end_ts = next((b["end_ts"] for b in reversed(part) if b["end_ts"]), None)
        out.append(
            {
                "start_line": part[0]["start_line"],
                "end_line": part[-1]["end_line"],
                "total": sum(b["total"] for b in part),
                "fatal": sum(b["fatal"] for b in part),
                "error": sum(b["error"] for b in part),
                "warn": sum(b["warn"] for b in part),
                "info": sum(b["info"] for b in part),
                "start_ts": start_ts,
                "end_ts": end_ts,
            }
        )
    return out


def _materialize_streaming_digest(
    entries_by_line: dict[int, LogEntry],
    total_lines: int,
) -> list[LogEntry]:
    """Convert selected line entries from streaming parse into gap-annotated digest entries."""
    if not entries_by_line:
        return []
    out: list[LogEntry] = []
    prev_line = -1
    for line_no in sorted(entries_by_line):
        entry = entries_by_line[line_no]
        if prev_line != -1 and line_no > prev_line + 1:
            skipped = line_no - prev_line - 1
            out.append(
                LogEntry(
                    line_no=prev_line,
                    raw=f"... [{skipped} routine/duplicate lines omitted between L{prev_line}-L{line_no}] ...",
                    level="OTHER",
                    timestamp=None,
                    is_continuation=True,
                )
            )
        out.append(entry)
        prev_line = line_no
    if total_lines > 0 and prev_line != -1 and prev_line < total_lines:
        skipped = total_lines - prev_line
        out.append(
            LogEntry(
                line_no=prev_line,
                raw=f"... [{skipped} routine/duplicate lines omitted between L{prev_line}-L{total_lines}] ...",
                level="OTHER",
                timestamp=None,
                is_continuation=True,
            )
        )
    return out


def parse_log_file(
    log_id: str,
    filename: str,
    file_path: Path,
    size_bytes: int,
    encoding: str | None = None,
    owns_file: bool = True,
    progress_cb: Callable[[int, int], None] | None = None,
) -> ParsedLog:
    """Stream-parse a multi-GB log file from disk with tiny constant RAM footprint."""
    enc = encoding or detect_file_encoding(file_path)
    level_counts: Counter[str] = Counter()
    http_status_counts: Counter[str] = Counter()
    error_endpoints: Counter[str] = Counter()
    groups: dict[str, dict[str, Any]] = {}
    active_stack_group: dict[str, Any] | None = None

    first_ts: str | None = None
    last_ts: str | None = None
    prev_level = "OTHER"
    total_lines = 0
    char_count = 0

    line_offsets: list[int] = []
    byte_offset = 0

    # Streaming mini-buckets (auto-merged to stay <= 480 dicts in RAM)
    mini_buckets: list[dict[str, Any]] = []
    bucket_stride = 1
    cur_bucket: dict[str, Any] | None = None

    # Streaming smart digest buffers (bounded memory even on 1 GB+ logs)
    head_entries: list[LogEntry] = []
    tail_entries: deque[LogEntry] = deque(maxlen=5)
    recent_ctx: deque[LogEntry] = deque(maxlen=2)
    smart_selected: dict[int, LogEntry] = {}
    err_selected: dict[int, LogEntry] = {}
    seen_digest_sigs: set[str] = set()
    active_first_capture_rem = 0
    active_err_capture_rem = 0
    last_err_sig_blocks: dict[str, list[LogEntry]] = {}
    active_last_sig: str | None = None
    active_last_rem = 0
    milestone_head_count = 0
    milestone_tail: deque[LogEntry] = deque(maxlen=MAX_DIGEST_MILESTONES)

    last_progress_bytes = 0
    progress_step = max(2 * 1024 * 1024, size_bytes // 50) if size_bytes > 0 else 4 * 1024 * 1024

    with open(file_path, "rb") as f:
        for idx, raw_line in enumerate(f, start=1):
            if (idx - 1) % INDEX_STRIDE == 0:
                line_offsets.append(byte_offset)
            byte_offset += len(raw_line)
            total_lines = idx

            line = raw_line.decode(enc, errors="replace").rstrip("\r\n")
            char_count += len(line) + 1

            is_cont = is_stack_continuation(line)
            ts = None if is_cont else extract_timestamp(line)
            if ts:
                if first_ts is None:
                    first_ts = ts
                last_ts = ts

            level = detect_level(line)
            if level == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
                effective_level = prev_level
            else:
                effective_level = level
                if not is_cont:
                    prev_level = level

            entry = LogEntry(
                line_no=idx,
                raw=line,
                level=effective_level,
                timestamp=ts,
                is_continuation=is_cont,
            )

            if idx <= 5:
                head_entries.append(entry)
            tail_entries.append(entry)

            # Streaming timeline mini-buckets
            if cur_bucket is None:
                cur_bucket = {
                    "start_line": idx,
                    "end_line": idx,
                    "total": 0,
                    "fatal": 0,
                    "error": 0,
                    "warn": 0,
                    "info": 0,
                    "start_ts": ts,
                    "end_ts": ts,
                }
            cur_bucket["end_line"] = idx
            cur_bucket["total"] += 1
            if ts:
                if cur_bucket["start_ts"] is None:
                    cur_bucket["start_ts"] = ts
                cur_bucket["end_ts"] = ts
            if not is_cont:
                level_counts[effective_level] += 1
                if effective_level == "FATAL":
                    cur_bucket["fatal"] += 1
                elif effective_level == "ERROR":
                    cur_bucket["error"] += 1
                elif effective_level == "WARN":
                    cur_bucket["warn"] += 1
                elif effective_level == "INFO":
                    cur_bucket["info"] += 1

                if '" ' in line or "status" in line.lower() or "http" in line.lower():
                    http_m = HTTP_STATUS_RE.search(line)
                    if http_m:
                        endpoint = http_m.group(1)
                        status = http_m.group(2) or http_m.group(3)
                        if status:
                            http_status_counts[status] += 1
                            if status.startswith(("4", "5")) and endpoint:
                                error_endpoints[f"{status} {endpoint}"] += 1

            if cur_bucket["total"] >= bucket_stride:
                mini_buckets.append(cur_bucket)
                cur_bucket = None
                if len(mini_buckets) >= 480:
                    merged: list[dict[str, Any]] = []
                    for j in range(0, len(mini_buckets), 2):
                        if j + 1 < len(mini_buckets):
                            a, b = mini_buckets[j], mini_buckets[j + 1]
                            merged.append(
                                {
                                    "start_line": a["start_line"],
                                    "end_line": b["end_line"],
                                    "total": a["total"] + b["total"],
                                    "fatal": a["fatal"] + b["fatal"],
                                    "error": a["error"] + b["error"],
                                    "warn": a["warn"] + b["warn"],
                                    "info": a["info"] + b["info"],
                                    "start_ts": a["start_ts"] or b["start_ts"],
                                    "end_ts": b["end_ts"] or a["end_ts"],
                                }
                            )
                        else:
                            merged.append(mini_buckets[j])
                    mini_buckets = merged
                    bucket_stride *= 2

            # Group signatures & capture streaming smart digest
            if not is_cont and effective_level in ("FATAL", "ERROR", "WARN"):
                active_first_capture_rem = 0
                active_err_capture_rem = 0
                active_last_sig = None
                active_last_rem = 0

                sig = normalize_signature(line)
                g = groups.get(sig)
                if g is None:
                    if len(groups) < MAX_TRACKED_SIGNATURES:
                        g = {
                            "signature": sig,
                            "level": effective_level,
                            "count": 0,
                            "first_line": idx,
                            "last_line": idx,
                            "first_ts": ts,
                            "last_ts": ts,
                            "sample": line[:500],
                            "sample_stack": [],
                        }
                        groups[sig] = g
                        active_stack_group = g
                    else:
                        active_stack_group = None
                else:
                    active_stack_group = None

                if g is not None:
                    g["count"] += 1
                    g["last_line"] = idx
                    if ts:
                        g["last_ts"] = ts

                if sig not in seen_digest_sigs and len(seen_digest_sigs) < MAX_DIGEST_SIGNATURES:
                    seen_digest_sigs.add(sig)
                    for ctx_e in recent_ctx:
                        smart_selected[ctx_e.line_no] = ctx_e
                    if recent_ctx:
                        err_selected[recent_ctx[-1].line_no] = recent_ctx[-1]
                    smart_selected[idx] = entry
                    err_selected[idx] = entry
                    active_first_capture_rem = 12
                    active_err_capture_rem = 12
                elif effective_level in ("FATAL", "ERROR") and sig in seen_digest_sigs:
                    last_err_sig_blocks[sig] = [entry]
                    active_last_sig = sig
                    active_last_rem = 6
            elif is_cont:
                if active_stack_group is not None and len(active_stack_group["sample_stack"]) < 10:
                    active_stack_group["sample_stack"].append(line[:350])
                if active_first_capture_rem > 0:
                    smart_selected[idx] = entry
                    active_first_capture_rem -= 1
                if active_err_capture_rem > 0:
                    err_selected[idx] = entry
                    active_err_capture_rem -= 1
                if active_last_sig is not None and active_last_rem > 0:
                    last_err_sig_blocks[active_last_sig].append(entry)
                    active_last_rem -= 1
            else:
                active_stack_group = None
                active_first_capture_rem = 0
                active_err_capture_rem = 0
                active_last_sig = None
                active_last_rem = 0
                if MILESTONE_RE.search(line[:260]):
                    if milestone_head_count < MAX_DIGEST_MILESTONES:
                        smart_selected[idx] = entry
                        milestone_head_count += 1
                    else:
                        milestone_tail.append(entry)

            recent_ctx.append(entry)

            if progress_cb is not None and (byte_offset - last_progress_bytes >= progress_step):
                last_progress_bytes = byte_offset
                progress_cb(byte_offset, size_bytes)

    if cur_bucket is not None:
        mini_buckets.append(cur_bucket)

    if progress_cb is not None and size_bytes > 0:
        progress_cb(size_bytes, size_bytes)

    for e in head_entries:
        smart_selected[e.line_no] = e
    for e in tail_entries:
        smart_selected[e.line_no] = e
    for e in milestone_tail:
        smart_selected[e.line_no] = e
    for block in last_err_sig_blocks.values():
        for e in block:
            smart_selected[e.line_no] = e
            err_selected[e.line_no] = e

    smart_digest_entries = _materialize_streaming_digest(smart_selected, total_lines)
    errors_digest_entries = _materialize_streaming_digest(err_selected, total_lines)

    severity_rank = {"FATAL": 0, "ERROR": 1, "WARN": 2}
    top_issues = sorted(
        groups.values(),
        key=lambda x: (severity_rank.get(x["level"], 9), -x["count"], x["first_line"]),
    )[:50]

    buckets = _collapse_mini_buckets(mini_buckets, target_count=24)

    summary = {
        "log_id": log_id,
        "filename": filename,
        "encoding": enc,
        "size_bytes": size_bytes,
        "total_lines": total_lines,
        "char_count": max(0, char_count - 1),
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "levels": {
            "FATAL": level_counts.get("FATAL", 0),
            "ERROR": level_counts.get("ERROR", 0),
            "WARN": level_counts.get("WARN", 0),
            "INFO": level_counts.get("INFO", 0),
            "DEBUG": level_counts.get("DEBUG", 0),
            "TRACE": level_counts.get("TRACE", 0),
            "OTHER": level_counts.get("OTHER", 0),
        },
        "unique_issue_patterns": len(groups),
        "top_issues": top_issues,
        "http_statuses": dict(http_status_counts.most_common(20)),
        "top_http_errors": [{"endpoint": k, "count": v} for k, v in error_endpoints.most_common(15)],
        "timeline_buckets": buckets,
    }

    return ParsedLog(
        log_id=log_id,
        filename=filename,
        encoding=enc,
        size_bytes=size_bytes,
        raw_text="",
        entries=[],
        summary=summary,
        file_path=file_path,
        owns_file=owns_file,
        line_offsets=line_offsets,
        smart_digest_entries=smart_digest_entries,
        errors_digest_entries=errors_digest_entries,
    )


def format_summary_for_llm(parsed: ParsedLog) -> str:
    """Create a compact, information-dense deterministic summary for LLM prompts."""
    s = parsed.summary
    lv = s["levels"]
    parts = [
        f"File: {s['filename']} ({s['total_lines']} lines, {s['size_bytes']} bytes, encoding={s['encoding']})",
        f"Time span: {s['first_timestamp'] or 'N/A'} -> {s['last_timestamp'] or 'N/A'}",
        (
            "Severity counts (non-continuation lines): "
            f"FATAL={lv['FATAL']}, ERROR={lv['ERROR']}, WARN={lv['WARN']}, "
            f"INFO={lv['INFO']}, DEBUG={lv['DEBUG']}, TRACE={lv['TRACE']}, OTHER={lv['OTHER']}"
        ),
        f"Unique FATAL/ERROR/WARN patterns: {s['unique_issue_patterns']}",
    ]

    if s["http_statuses"]:
        parts.append("HTTP status distribution: " + ", ".join(f"{k}:{v}" for k, v in s["http_statuses"].items()))
    if s["top_http_errors"]:
        parts.append(
            "Top HTTP 4xx/5xx endpoints: "
            + "; ".join(f"{item['endpoint']} ({item['count']}x)" for item in s["top_http_errors"][:12])
        )

    # Highlight anomaly buckets
    hotspot_buckets = [b for b in s.get("timeline_buckets", []) if (b["fatal"] + b["error"]) > 0]
    if hotspot_buckets:
        hotspot_buckets.sort(key=lambda b: -(b["fatal"] * 5 + b["error"] * 2 + b["warn"]))
        parts.append(
            "Top error-density line windows: "
            + "; ".join(
                f"L{b['start_line']}-L{b['end_line']} (FATAL={b['fatal']}, ERROR={b['error']}, WARN={b['warn']})"
                for b in hotspot_buckets[:6]
            )
        )

    if s["top_issues"]:
        parts.append("\nTop recurring FATAL/ERROR/WARN signatures across 100% of the log:")
        for i, issue in enumerate(s["top_issues"][:30], start=1):
            ts_info = ""
            if issue["first_ts"]:
                ts_info = f" | ts={issue['first_ts']}..{issue['last_ts'] or issue['first_ts']}"
            parts.append(
                f"{i}. [{issue['level']}] x{issue['count']} (lines {issue['first_line']}-{issue['last_line']}{ts_info})\n"
                f"   Sample: {issue['sample']}"
            )
            if issue["sample_stack"]:
                stack_preview = " | ".join(line.strip() for line in issue["sample_stack"][:4])
                parts.append(f"   Stack: {stack_preview}")

    return "\n".join(parts)


def build_smart_digest(parsed: ParsedLog, max_chars: int = 24000, errors_only: bool = False) -> list[dict[str, Any]]:
    """Build a losslessly-deduplicated chronological diagnostic digest covering 100% of the log.

    Turns multi-megabyte repetitive logs into 1-3 dense passes containing:
    - First & last occurrences of every unique FATAL/ERROR/WARN signature with surrounding context & stack traces
    - Lifecycle milestones (startup, restart, shutdown, OOM, recovery) unless errors_only=True
    - Collapsed repeat summaries so no part of the file is skipped
    """
    if parsed.file_path is not None:
        digest_list = parsed.errors_digest_entries if errors_only else parsed.smart_digest_entries
        return chunk_log_entries(digest_list or [], max_chars=max_chars)

    entries = parsed.entries
    if not entries:
        return []

    total = len(entries)
    selected_indices: set[int] = set()
    seen_first_sig: dict[str, int] = {}
    last_sig_idx: dict[str, int] = {}
    sig_counts: Counter[str] = Counter()

    # Always include head (first 5) and tail (last 5) unless errors_only
    if not errors_only:
        for i in range(min(5, total)):
            selected_indices.add(i)
        for i in range(max(0, total - 5), total):
            selected_indices.add(i)

    # First pass: locate first occurrence of every unique issue + milestones + last occurrence
    for idx, entry in enumerate(entries):
        if entry.is_continuation:
            continue
        if entry.level in ("FATAL", "ERROR", "WARN"):
            sig = normalize_signature(entry.raw)
            sig_counts[sig] += 1
            last_sig_idx[sig] = idx
            if sig not in seen_first_sig:
                seen_first_sig[sig] = idx
                # Include 2 preceding lines for root-cause context
                ctx_before = 1 if errors_only else 2
                for j in range(max(0, idx - ctx_before), idx + 1):
                    selected_indices.add(j)
                # Include attached stack trace / continuation lines
                k = idx + 1
                while k < total and entries[k].is_continuation and (k - idx) <= 12:
                    selected_indices.add(k)
                    k += 1
        elif not errors_only and MILESTONE_RE.search(entry.raw[:260]):
            selected_indices.add(idx)

    # Include last occurrence of recurring FATAL/ERROR patterns so end-state is visible
    for sig, last_idx in last_sig_idx.items():
        if sig_counts[sig] > 1 and entries[last_idx].level in ("FATAL", "ERROR"):
            selected_indices.add(last_idx)
            k = last_idx + 1
            while k < total and entries[k].is_continuation and (k - last_idx) <= 6:
                selected_indices.add(k)
                k += 1

    # Materialize formatted digest lines with skip markers
    sorted_idx = sorted(selected_indices)
    digest_entries: list[LogEntry] = []
    prev = -1
    for idx in sorted_idx:
        if prev != -1 and idx > prev + 1:
            skipped = idx - prev - 1
            digest_entries.append(
                LogEntry(
                    line_no=entries[prev].line_no,
                    raw=f"... [{skipped} routine/duplicate lines omitted between L{entries[prev].line_no}-L{entries[idx].line_no}] ...",
                    level="OTHER",
                    timestamp=None,
                    is_continuation=True,
                )
            )
        digest_entries.append(entries[idx])
        prev = idx

    return chunk_log_entries(digest_entries, max_chars=max_chars)


def chunk_log_entries(entries: list[LogEntry], max_chars: int = 24000) -> list[dict[str, Any]]:
    """Split log entries into logical chunks without breaking stack traces mid-block."""
    if not entries:
        return []

    max_chars = max(3000, max_chars)
    chunks: list[dict[str, Any]] = []
    current_lines: list[str] = []
    current_chars = 0
    start_line = entries[0].line_no
    fatal_count = 0
    error_count = 0
    warn_count = 0

    def flush(end_line: int) -> None:
        nonlocal current_lines, current_chars, start_line, fatal_count, error_count, warn_count
        if not current_lines:
            return
        chunks.append(
            {
                "index": len(chunks) + 1,
                "start_line": start_line,
                "end_line": end_line,
                "line_count": len(current_lines),
                "char_count": current_chars,
                "fatal_count": fatal_count,
                "error_count": error_count,
                "warn_count": warn_count,
                "text": "\n".join(current_lines),
            }
        )
        current_lines = []
        current_chars = 0
        fatal_count = 0
        error_count = 0
        warn_count = 0

    for entry in entries:
        formatted = entry.raw if entry.raw.startswith("... [") else f"L{entry.line_no}: {entry.raw}"
        if len(formatted) > max_chars // 2:
            formatted = formatted[: max_chars // 2] + " ...[truncated line]"

        line_len = len(formatted) + 1
        should_flush = current_lines and (current_chars + line_len > max_chars)
        if should_flush and (not entry.is_continuation or current_chars > max_chars * 1.25):
            flush(entry.line_no - 1)
            start_line = entry.line_no

        current_lines.append(formatted)
        current_chars += line_len
        if not entry.is_continuation:
            if entry.level == "FATAL":
                fatal_count += 1
            elif entry.level == "ERROR":
                error_count += 1
            elif entry.level == "WARN":
                warn_count += 1

    flush(entries[-1].line_no)
    return chunks


def iter_exhaustive_chunks(parsed: ParsedLog, max_chars: int = 24000) -> Iterator[dict[str, Any]]:
    """Yield logical log chunks from either in-memory entries or a disk-backed file."""
    if parsed.file_path is None:
        for chunk in chunk_log_entries(parsed.entries, max_chars=max_chars):
            yield chunk
        return

    max_chars = max(3000, max_chars)
    current_lines: list[str] = []
    current_chars = 0
    start_line = 1
    fatal_count = 0
    error_count = 0
    warn_count = 0
    chunk_idx = 0
    prev_level = "OTHER"

    with open(parsed.file_path, "rb") as f:
        for idx, raw_line in enumerate(f, start=1):
            line = raw_line.decode(parsed.encoding, errors="replace").rstrip("\r\n")
            is_cont = is_stack_continuation(line)
            level = detect_level(line)
            if level == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
                eff = prev_level
            else:
                eff = level
                if not is_cont:
                    prev_level = level

            formatted = f"L{idx}: {line}"
            if len(formatted) > max_chars // 2:
                formatted = formatted[: max_chars // 2] + " ...[truncated line]"

            line_len = len(formatted) + 1
            should_flush = current_lines and (current_chars + line_len > max_chars)
            if should_flush and (not is_cont or current_chars > max_chars * 1.25):
                chunk_idx += 1
                yield {
                    "index": chunk_idx,
                    "start_line": start_line,
                    "end_line": idx - 1,
                    "line_count": len(current_lines),
                    "char_count": current_chars,
                    "fatal_count": fatal_count,
                    "error_count": error_count,
                    "warn_count": warn_count,
                    "text": "\n".join(current_lines),
                }
                current_lines = []
                current_chars = 0
                fatal_count = 0
                error_count = 0
                warn_count = 0
                start_line = idx

            current_lines.append(formatted)
            current_chars += line_len
            if not is_cont:
                if eff == "FATAL":
                    fatal_count += 1
                elif eff == "ERROR":
                    error_count += 1
                elif eff == "WARN":
                    warn_count += 1

    if current_lines:
        chunk_idx += 1
        yield {
            "index": chunk_idx,
            "start_line": start_line,
            "end_line": parsed.summary.get("total_lines", start_line + len(current_lines) - 1),
            "line_count": len(current_lines),
            "char_count": current_chars,
            "fatal_count": fatal_count,
            "error_count": error_count,
            "warn_count": warn_count,
            "text": "\n".join(current_lines),
        }


def filter_parsed_log(
    parsed: ParsedLog,
    level: str = "ALL",
    query: str = "",
    use_regex: bool = False,
    offset: int = 0,
    limit: int = 200,
) -> dict[str, Any]:
    """Filter and paginate either an in-memory ParsedLog or a multi-GB disk-backed ParsedLog."""
    if parsed.file_path is None:
        return filter_entries(parsed.entries, level=level, query=query, use_regex=use_regex, offset=offset, limit=limit)

    level_upper = (level or "ALL").upper()
    query_clean = (query or "").strip()
    query_lower = query_clean.lower()
    pattern: re.Pattern[str] | None = None
    if query_clean and use_regex:
        try:
            pattern = re.compile(query_clean, re.IGNORECASE)
        except re.error as exc:
            return {"error": f"Invalid regular expression: {exc}", "total": 0, "items": []}

    # O(1) seek path for unfiltered browsing / jump-to-line on massive files
    if level_upper == "ALL" and not query_clean:
        total_lines = int(parsed.summary.get("total_lines") or 0)
        if offset >= total_lines or total_lines == 0:
            return {"total": total_lines, "offset": offset, "limit": limit, "items": []}
        bucket_idx = min(offset // INDEX_STRIDE, max(0, len(parsed.line_offsets) - 1))
        start_line_no = bucket_idx * INDEX_STRIDE + 1
        seek_pos = parsed.line_offsets[bucket_idx] if parsed.line_offsets else 0
        items: list[dict[str, Any]] = []
        prev_level = "OTHER"
        with open(parsed.file_path, "rb") as f:
            f.seek(seek_pos)
            cur_line_no = start_line_no
            target_start = offset + 1
            while len(items) < limit:
                raw_line = f.readline()
                if not raw_line:
                    break
                line = raw_line.decode(parsed.encoding, errors="replace").rstrip("\r\n")
                is_cont = is_stack_continuation(line)
                lvl = detect_level(line)
                if lvl == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
                    eff = prev_level
                else:
                    eff = lvl
                    if not is_cont:
                        prev_level = lvl
                if cur_line_no >= target_start:
                    ts = None if is_cont else extract_timestamp(line)
                    items.append(
                        {
                            "line_no": cur_line_no,
                            "level": eff,
                            "timestamp": ts,
                            "is_continuation": is_cont,
                            "text": line,
                        }
                    )
                cur_line_no += 1
        return {"total": total_lines, "offset": offset, "limit": limit, "items": items}

    # Streaming filter/search pass (zero extra RAM)
    matched: list[dict[str, Any]] = []
    total_matched = 0
    end_idx = offset + limit
    prev_level = "OTHER"
    need_level = level_upper != "ALL"

    with open(parsed.file_path, "rb") as f:
        for idx, raw_line in enumerate(f, start=1):
            line = raw_line.decode(parsed.encoding, errors="replace").rstrip("\r\n")
            if query_clean and pattern is None and query_lower not in line.lower():
                if need_level:
                    is_cont = is_stack_continuation(line)
                    if not is_cont:
                        prev_level = detect_level(line)
                continue

            is_cont = is_stack_continuation(line)
            lvl = detect_level(line)
            if lvl == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
                eff = prev_level
            else:
                eff = lvl
                if not is_cont:
                    prev_level = lvl

            if level_upper != "ALL":
                if level_upper == "ERRORS_ONLY":
                    if eff not in ("FATAL", "ERROR"):
                        continue
                elif level_upper == "ISSUES":
                    if eff not in ("FATAL", "ERROR", "WARN"):
                        continue
                elif eff != level_upper:
                    continue

            if pattern is not None and not pattern.search(line):
                continue

            if total_matched >= offset and total_matched < end_idx:
                ts = None if is_cont else extract_timestamp(line)
                matched.append(
                    {
                        "line_no": idx,
                        "level": eff,
                        "timestamp": ts,
                        "is_continuation": is_cont,
                        "text": line,
                    }
                )
            total_matched += 1

    return {"total": total_matched, "offset": offset, "limit": limit, "items": matched}


def filter_entries(
    entries: list[LogEntry],
    level: str = "ALL",
    query: str = "",
    use_regex: bool = False,
    offset: int = 0,
    limit: int = 200,
) -> dict[str, Any]:
    """Filter and paginate log entries for the Log Explorer UI."""
    level_upper = (level or "ALL").upper()
    pattern: re.Pattern[str] | None = None
    query_lower = (query or "").strip().lower()

    if query and use_regex:
        try:
            pattern = re.compile(query, re.IGNORECASE)
        except re.error as exc:
            return {"error": f"Invalid regular expression: {exc}", "total": 0, "items": []}

    matched: list[dict[str, Any]] = []
    total_matched = 0
    end_idx = offset + limit

    for e in entries:
        if level_upper != "ALL":
            if level_upper == "ERRORS_ONLY":
                if e.level not in ("FATAL", "ERROR"):
                    continue
            elif level_upper == "ISSUES":
                if e.level not in ("FATAL", "ERROR", "WARN"):
                    continue
            elif e.level != level_upper:
                continue

        if query:
            if pattern is not None:
                if not pattern.search(e.raw):
                    continue
            elif query_lower not in e.raw.lower():
                continue

        if total_matched >= offset and total_matched < end_idx:
            matched.append(
                {
                    "line_no": e.line_no,
                    "level": e.level,
                    "timestamp": e.timestamp,
                    "is_continuation": e.is_continuation,
                    "text": e.raw,
                }
            )
        total_matched += 1

    return {
        "total": total_matched,
        "offset": offset,
        "limit": limit,
        "items": matched,
    }


def search_relevant_excerpts(parsed: ParsedLog, question: str, max_chars: int = 10000) -> str:
    """Retrieve the most relevant log excerpts for a user's follow-up question."""
    raw_tokens = re.findall(r"[A-Za-z0-9_./:-]{3,}", question)
    stop_words = {"the", "and", "for", "with", "that", "this", "from", "what", "why", "how", "when", "where", "are", "was", "were", "log", "logs", "error", "errors"}
    tokens = [t.lower() for t in raw_tokens if t.lower() not in stop_words]
    explicit_lines = {int(m) for m in re.findall(r"\b(?:L|line\s*)(\d+)\b", question, re.IGNORECASE)}

    if parsed.file_path is not None:
        return _search_relevant_excerpts_file(parsed, tokens, explicit_lines, max_chars=max_chars)

    entries = parsed.entries
    if not entries:
        return ""

    scored_indices: list[tuple[int, int]] = []
    for idx, entry in enumerate(entries):
        score = 0
        if entry.line_no in explicit_lines:
            score += 50
        lower_raw = entry.raw.lower()
        for tok in tokens:
            if tok in lower_raw:
                score += 10
        if entry.level == "FATAL":
            score += 3
        elif entry.level == "ERROR":
            score += 2
        elif entry.level == "WARN":
            score += 1
        if score > (2 if tokens else 0):
            scored_indices.append((score, idx))

    scored_indices.sort(key=lambda x: (-x[0], x[1]))

    selected_indices: set[int] = set()
    for _, idx in scored_indices[:35]:
        for neighbor in range(max(0, idx - 2), min(len(entries), idx + 3)):
            selected_indices.add(neighbor)

    if not selected_indices:
        for idx, e in enumerate(entries):
            if idx < 25 or idx >= len(entries) - 25 or e.level in ("FATAL", "ERROR"):
                selected_indices.add(idx)

    sorted_indices = sorted(selected_indices)
    lines_out: list[str] = []
    total_chars = 0
    prev_idx = -2
    for idx in sorted_indices:
        if idx > prev_idx + 1 and lines_out:
            lines_out.append("...")
        line_str = f"L{entries[idx].line_no}: {entries[idx].raw[:400]}"
        if total_chars + len(line_str) + 1 > max_chars:
            break
        lines_out.append(line_str)
        total_chars += len(line_str) + 1
        prev_idx = idx

    return "\n".join(lines_out)


def _search_relevant_excerpts_file(
    parsed: ParsedLog,
    tokens: list[str],
    explicit_lines: set[int],
    max_chars: int = 10000,
) -> str:
    """Stream-search a disk-backed multi-GB log file for relevant Q&A excerpts with bounded RAM."""
    if parsed.file_path is None:
        return ""
    min_score = 2 if tokens else 0
    top_heap: list[tuple[int, int]] = []  # (score, -line_no)
    prev_level = "OTHER"

    with open(parsed.file_path, "rb") as f:
        for idx, raw_line in enumerate(f, start=1):
            line = raw_line.decode(parsed.encoding, errors="replace").rstrip("\r\n")
            score = 0
            if idx in explicit_lines:
                score += 50
            lower_raw = line.lower()
            for tok in tokens:
                if tok in lower_raw:
                    score += 10
            is_cont = is_stack_continuation(line)
            lvl = detect_level(line)
            if lvl == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
                eff = prev_level
            else:
                eff = lvl
                if not is_cont:
                    prev_level = lvl
            if eff == "FATAL":
                score += 3
            elif eff == "ERROR":
                score += 2
            elif eff == "WARN":
                score += 1
            if score > min_score:
                item = (score, -idx)
                if len(top_heap) < 35:
                    heapq.heappush(top_heap, item)
                elif item > top_heap[0]:
                    heapq.heapreplace(top_heap, item)

    target_lines: set[int] = set()
    total_lines = int(parsed.summary.get("total_lines") or 0)
    for _, neg_lno in top_heap:
        lno = -neg_lno
        for n in range(max(1, lno - 2), min(total_lines, lno + 2) + 1):
            target_lines.add(n)

    if not target_lines:
        for i in range(1, min(26, total_lines + 1)):
            target_lines.add(i)
        for i in range(max(1, total_lines - 24), total_lines + 1):
            target_lines.add(i)

    lines_out: list[str] = []
    total_chars = 0
    prev_lno = -2
    max_needed = max(target_lines) if target_lines else 0
    with open(parsed.file_path, "rb") as f:
        for idx, raw_line in enumerate(f, start=1):
            if idx > max_needed:
                break
            if idx in target_lines:
                if idx > prev_lno + 1 and lines_out:
                    lines_out.append("...")
                line = raw_line.decode(parsed.encoding, errors="replace").rstrip("\r\n")
                line_str = f"L{idx}: {line[:400]}"
                if total_chars + len(line_str) + 1 > max_chars:
                    break
                lines_out.append(line_str)
                total_chars += len(line_str) + 1
                prev_lno = idx

    return "\n".join(lines_out)
