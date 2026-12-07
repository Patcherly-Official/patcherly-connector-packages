"""Log history summary (first-run setup "What already happened").

After pairing the agent reads the end of each monitored log once, keeps the
error lines of the last N days, groups them here and sends one summary
(POST /v1/targets/{id}/history-summary). Nothing from it is ingested as an
error. Pure helpers; the agent does the HTTP. Same rules as the WordPress
plugin and the Node / PHP agents.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from lib.file_context_reader import extract_source_location

LEVEL_RANK = {"fatal": 0, "error": 1, "warning": 2, "deprecated": 3, "notice": 4}
_TS_RE = re.compile(
    r"^\[([^\]]+)\]\s*|^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s*"
)
_PHP_LEVEL_RE = re.compile(
    r"^(?:PHP\s+)?(Recoverable fatal error|Fatal error|Parse error|Warning|Deprecated|Notice)\s*:\s*", re.I
)
# Logger prefixes: "production.ERROR: ", "ERROR:root:", "ERROR " (upper case), "[error] ".
_LOGGER_LEVEL_RE = re.compile(
    r"^(?:\w+\.)?(EMERGENCY|ALERT|CRITICAL|FATAL|ERROR|WARNING|WARN|NOTICE|DEPRECATED)(?::\w+:\s*|:\s*|\s+)"
)
_BRACKET_LEVEL_RE = re.compile(r"^\[(emerg|alert|crit|critical|fatal|error|warn|warning|notice|deprecated)\]\s*", re.I)
_THROWN_IN_RE = re.compile(r"\s+in\s+(?:/|[A-Za-z]:[\\/])\S+?(?::\d+|\s+on line\s+\d+).*$", re.I)


def _level_of(word: str) -> str:
    w = (word or "").lower()
    if re.search(r"fatal|parse|emerg|alert|crit", w):
        return "fatal"
    if w.startswith("warn"):
        return "warning"
    if w in ("deprecated", "notice"):
        return w
    return "error"


def _parse_ts(raw: str) -> Optional[float]:
    text = raw.strip().replace(",", ".")
    for candidate in (text, text.replace("Z", "+00:00")):
        try:
            dt = datetime.fromisoformat(candidate)
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            pass
    for fmt in ("%d-%b-%Y %H:%M:%S %Z", "%d-%b-%Y %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return None


def parse_history_event(event: str) -> Optional[Dict[str, Any]]:
    """One error event to {ts, level, message, file, line}, or None when it is not an error."""
    lines = str(event or "").splitlines()
    first = (lines[0] if lines else "").strip()
    if not first:
        return None
    ts = None
    m = _TS_RE.match(first)
    if m:
        ts = _parse_ts(m.group(1) or m.group(2))
        if ts is not None:
            first = first[m.end():]
    level = None
    message = first
    php = _PHP_LEVEL_RE.match(first)
    logger = None if php else (_LOGGER_LEVEL_RE.match(first) or _BRACKET_LEVEL_RE.match(first))
    if php:
        level, message = _level_of(php.group(1)), first[php.end():]
    elif logger:
        level, message = _level_of(logger.group(1)), first[logger.end():]
    elif re.search(r"\b(error|exception|traceback)\b", first, re.I):
        level = "fatal" if re.search(r"\b(uncaught|unhandled)\b", first, re.I) else "error"
    if level is None:
        return None
    # A traceback's first line says nothing: use its exception line.
    if re.match(r"^Traceback\b", message, re.I):
        for ln in reversed(lines):
            if re.match(r"^[\w.]+(?:Error|Exception)\b", ln.strip()):
                message = ln.strip()
                break
    message = re.sub(r"\s+", " ", _THROWN_IN_RE.sub("", message)).strip()[:500]
    if not message:
        return None
    path, line = extract_source_location(event)
    return {"ts": ts, "level": level, "message": message, "file": path or None, "line": int(line) if line is not None else None}


def group_history_events(events: Iterable[str], since_ts: float, max_groups: int = 200) -> List[Dict[str, Any]]:
    """Groups (fatal first, then by count) of the events newer than since_ts."""
    groups: Dict[tuple, Dict[str, Any]] = {}
    for event in events:
        p = parse_history_event(event)
        if p is None or (p["ts"] is not None and p["ts"] < since_ts):
            continue
        key = (p["level"], p["message"], p["file"], p["line"])
        seen = datetime.fromtimestamp(p["ts"], tz=timezone.utc).isoformat() if p["ts"] is not None else None
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "level": p["level"], "message": p["message"], "file": p["file"], "line": p["line"],
                "count": 0, "first_seen": seen, "last_seen": seen,
            }
        g["count"] += 1
        if seen and (not g["first_seen"] or seen < g["first_seen"]):
            g["first_seen"] = seen
        if seen and (not g["last_seen"] or seen > g["last_seen"]):
            g["last_seen"] = seen
    ordered = sorted(groups.values(), key=lambda g: (LEVEL_RANK[g["level"]], -g["count"]))
    return ordered[: max(0, max_groups)]


def read_log_tail(path: str, max_bytes: int) -> str:
    """Text of the last max_bytes of a log file, without its first partial line."""
    if max_bytes <= 0:
        return ""
    try:
        size = os.path.getsize(path)
        start = max(0, size - max_bytes)
        with open(path, "rb") as fh:
            fh.seek(start)
            text = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    if start == 0:
        return text
    nl = text.find("\n")
    return "" if nl == -1 else text[nl + 1:]
