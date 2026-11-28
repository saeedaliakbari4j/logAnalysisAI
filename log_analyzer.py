"""Deterministic full-log parser, pattern grouper, chunker, and search engine.

Uses only the Python standard library so the project remains 100% portable.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

# Common timestamp patterns at or near the start of log lines
TIMESTAMP_PATTERNS = [
    # ISO 8601: 2026-11-28T15:04:05.123Z or 2026-11-28 15:04:05,123
    re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\b"),
    # Slash date: 2026/11/28 15:04:05 or 28/11/2026 15:04:05
    re.compile(r"\b(\d{2,4}/\d{2}/\d{2,4}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\b"),
    # Apache/Nginx CLF: [28/Nov/2026:15:04:05 +0330]
    re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]"),
    # Syslog: Nov 28 15:04:05
    re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"),
]

# Primary explicit log level tokens (checked first so "WARN ... Failed login" stays WARN)
EXPLICIT_LEVEL_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("FATAL", re.compile(r"(?:^|[\s\[|:(])(FATAL|CRITICAL|CRIT|PANIC|EMERGENCY|EMERG)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("ERROR", re.compile(r"(?:^|[\s\[|:(])(ERROR|ERR|SEVERE)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("WARN", re.compile(r"(?:^|[\s\[|:(])(WARN|WARNING)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("INFO", re.compile(r"(?:^|[\s\[|:(])(INFO|INFORMATION|NOTICE)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("DEBUG", re.compile(r"(?:^|[\s\[|:(])(DEBUG|DBG)(?:$|[\s\]|):,])", re.IGNORECASE)),
    ("TRACE", re.compile(r"(?:^|[\s\[|:(])(TRACE|VERBOSE)(?:$|[\s\]|):,])", re.IGNORECASE)),
]

# Secondary error keywords used ONLY when no explicit log level token was found
FALLBACK_ERROR_RE = re.compile(r"\b(FAIL|FAILED|EXCEPTION|TRACEBACK)\b", re.IGNORECASE)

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


def decode_log_bytes(raw: bytes) -> tuple[str, str]:
    """Decode raw bytes into text using common encodings with safe fallback."""
    for enc in ("utf-8-sig", "utf-8", "cp1256", "cp1252", "latin-1"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def extract_timestamp(line: str) -> str | None:
    """Extract the first recognizable timestamp string from a log line."""
    head = line[:160]
    for pattern in TIMESTAMP_PATTERNS:
        m = pattern.search(head)
        if m:
            return m.group(1)
    return None


def detect_level(line: str) -> str:
    """Classify the log severity level of a single line."""
    head = line[:200]
    for level, pattern in EXPLICIT_LEVEL_RULES:
        if pattern.search(head):
            return level
    if len(line) > 200:
        for level in ("FATAL", "ERROR", "WARN"):
            for name, pattern in EXPLICIT_LEVEL_RULES:
                if name == level and pattern.search(line):
                    return level
    if FALLBACK_ERROR_RE.search(line[:400]):
        return "ERROR"
    return "OTHER"


def normalize_signature(line: str) -> str:
    """Normalize a log line into a reusable pattern signature for grouping."""
    text = line.strip()
    for pat in TIMESTAMP_PATTERNS:
        text = pat.sub("<TS>", text)
    text = RE_UUID.sub("<UUID>", text)
    text = RE_IP.sub("<IP>", text)
    text = RE_HEX.sub("<HEX>", text)
    text = RE_QUOTED.sub("<STR>", text)
    text = RE_NUM.sub("<N>", text)
    text = re.sub(r"\s+", " ", text)
    return text[:180]


@dataclass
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
    raw_text: str
    entries: list[LogEntry] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


def parse_log_text(log_id: str, filename: str, raw_text: str, size_bytes: int, encoding: str = "utf-8") -> ParsedLog:
    """Parse every line of a log file and compute deterministic full-log analytics."""
    lines = raw_text.splitlines()
    entries: list[LogEntry] = []
    level_counts: Counter[str] = Counter()
    http_status_counts: Counter[str] = Counter()
    error_endpoints: Counter[str] = Counter()

    # Signature grouping for FATAL / ERROR / WARN
    groups: dict[str, dict[str, Any]] = {}

    first_ts: str | None = None
    last_ts: str | None = None
    prev_level = "OTHER"

    for idx, line in enumerate(lines, start=1):
        ts = extract_timestamp(line)
        if ts:
            if first_ts is None:
                first_ts = ts
            last_ts = ts

        is_cont = bool(STACK_CONTINUATION_RE.match(line))
        level = detect_level(line)
        if level == "OTHER" and is_cont and prev_level in ("FATAL", "ERROR", "WARN"):
            # Keep stack-trace lines visually tied to their parent severity,
            # while marking is_continuation=True so they aren't double-counted as separate errors.
            effective_level = prev_level
        else:
            effective_level = level
            if not is_cont:
                prev_level = level

        entries.append(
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

        # HTTP status tracking
        http_m = HTTP_STATUS_RE.search(line)
        if http_m:
            endpoint = http_m.group(1)
            status = http_m.group(2) or http_m.group(3)
            if status:
                http_status_counts[status] += 1
                if status.startswith(("4", "5")) and endpoint:
                    error_endpoints[f"{status} {endpoint}"] += 1

        # Group error/fatal/warn events (non-continuation lines)
        if not is_cont and effective_level in ("FATAL", "ERROR", "WARN"):
            sig = normalize_signature(line)
            if sig not in groups:
                groups[sig] = {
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
            g = groups[sig]
            g["count"] += 1
            g["last_line"] = idx
            if ts:
                g["last_ts"] = ts
            # Capture up to 6 lines of stack trace for the first occurrence
            if g["count"] == 1:
                g["_capturing_stack"] = True
        elif is_cont and entries and len(entries) >= 2:
            # Attach stack trace to the most recent group if it was the first occurrence
            for g in groups.values():
                if g.get("_capturing_stack") and g["last_line"] >= idx - 15 and len(g["sample_stack"]) < 8:
                    g["sample_stack"].append(line[:300])
                    break
        else:
            for g in groups.values():
                g.pop("_capturing_stack", None)

    for g in groups.values():
        g.pop("_capturing_stack", None)

    # Sort grouped issues by severity priority then occurrence count
    severity_rank = {"FATAL": 0, "ERROR": 1, "WARN": 2}
    top_issues = sorted(
        groups.values(),
        key=lambda x: (severity_rank.get(x["level"], 9), -x["count"], x["first_line"]),
    )[:40]

    # Divide log into up to 24 buckets to show error/warning density across the whole file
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

    summary = {
        "log_id": log_id,
        "filename": filename,
        "encoding": encoding,
        "size_bytes": size_bytes,
        "total_lines": total_lines,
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
            + "; ".join(f"{item['endpoint']} ({item['count']}x)" for item in s["top_http_errors"][:10])
        )

    if s["top_issues"]:
        parts.append("\nTop recurring FATAL/ERROR/WARN signatures across the entire log:")
        for i, issue in enumerate(s["top_issues"][:20], start=1):
            ts_info = ""
            if issue["first_ts"]:
                ts_info = f" | ts={issue['first_ts']}..{issue['last_ts'] or issue['first_ts']}"
            parts.append(
                f"{i}. [{issue['level']}] x{issue['count']} (lines {issue['first_line']}-{issue['last_line']}{ts_info})\n"
                f"   Sample: {issue['sample']}"
            )
            if issue["sample_stack"]:
                stack_preview = " | ".join(line.strip() for line in issue["sample_stack"][:3])
                parts.append(f"   Stack: {stack_preview}")

    return "\n".join(parts)


def chunk_log_entries(entries: list[LogEntry], max_chars: int = 12000) -> list[dict[str, Any]]:
    """Split the entire log into logical chunks without breaking stack traces mid-block."""
    if not entries:
        return []

    max_chars = max(2000, max_chars)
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
        formatted = f"L{entry.line_no}: {entry.raw}"
        # Truncate pathological single giant lines (e.g. minified dumps) so one line doesn't blow chunk budget
        if len(formatted) > max_chars // 2:
            formatted = formatted[: max_chars // 2] + " ...[truncated line]"

        line_len = len(formatted) + 1

        # Prefer flushing at non-continuation boundaries when exceeding max_chars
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
    entries = parsed.entries
    if not entries:
        return ""

    # Extract meaningful tokens (>= 3 chars) from the user's question
    raw_tokens = re.findall(r"[A-Za-z0-9_./:-]{3,}", question)
    stop_words = {"the", "and", "for", "with", "that", "this", "from", "what", "why", "how", "when", "where", "are", "was", "were", "log", "logs", "error", "errors"}
    tokens = [t.lower() for t in raw_tokens if t.lower() not in stop_words]

    # Also match explicit line numbers mentioned in the question (e.g. L123 or line 123)
    explicit_lines = {int(m) for m in re.findall(r"\b(?:L|line\s*)(\d+)\b", question, re.IGNORECASE)}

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
    # Include +-2 context lines around top matches
    for _, idx in scored_indices[:35]:
        for neighbor in range(max(0, idx - 2), min(len(entries), idx + 3)):
            selected_indices.add(neighbor)

    if not selected_indices:
        # Fallback: take first lines + error lines + last lines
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
