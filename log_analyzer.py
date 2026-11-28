"""Fast deterministic full-log parser, semantic compactor, chunker, and search engine.

Uses only the Python standard library so the project remains 100% portable.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# Common timestamp patterns at or near the start of log lines
TIMESTAMP_PATTERNS = [
    re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\b"),
    re.compile(r"\b(\d{2,4}/\d{2}/\d{2,4}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\b"),
    re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]"),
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


def extract_timestamp(line: str) -> str | None:
    """Extract the first recognizable timestamp string from a log line."""
    if not line:
        return None
    head = line[:140]
    for pattern in TIMESTAMP_PATTERNS:
        m = pattern.search(head)
        if m:
            return m.group(1)
    return None


def detect_level(line: str) -> str:
    """Classify the log severity level of a single line quickly."""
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
    raw_text: str
    entries: list[LogEntry] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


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
        is_cont = bool(STACK_CONTINUATION_RE.match(line)) if line else False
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

    raw_tokens = re.findall(r"[A-Za-z0-9_./:-]{3,}", question)
    stop_words = {"the", "and", "for", "with", "that", "this", "from", "what", "why", "how", "when", "where", "are", "was", "were", "log", "logs", "error", "errors"}
    tokens = [t.lower() for t in raw_tokens if t.lower() not in stop_words]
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
