"""Multi-line log error event extraction with incomplete-block carry.

When a connector polls mid-write, a Python traceback (or logging ERROR header
that precedes one) can arrive as two chunks. Emitting the first chunk alone
creates a duplicate incident with a different signature. Hold incomplete
trailing blocks and merge them on the next poll.
"""

from __future__ import annotations

import json
import re
import time
from typing import Dict, List, Optional, Tuple

_EXCEPTION_NAME = r'(?:Error|Exception|Rejection)(?: \[[\w-]+\])?'
# An exception that starts its line: "ValueError: bad", "TypeError [ERR_X]: bad", "AssertionError".
_EXCEPTION_LINE = re.compile(
    r'^\s*\[?(?:Uncaught\s+|Unhandled\s+)?(?:[A-Za-z_$][\w$]*\.)*[\w$]*' + _EXCEPTION_NAME + r'(?::|\]?\s*$)'
)
_EXCEPTION_IN_LINE = re.compile(_EXCEPTION_NAME + r'\s*:')
_ANY_NAME_LINE = re.compile(r'^[A-Za-z_$][\w$.]*(?: \[[\w-]+\])?:\s')
_ERROR_WORD = re.compile(
    r'\b(error|exception|traceback|fatal|critical|failed|failure|rejection)\b|^PHP\s+(?:Warning|Notice|Deprecated)\b',
    re.IGNORECASE,
)
_LOG_LINE = re.compile(
    r'^(?:\[?\d{4}-\d{2}-\d{2}[T ]|\[\d{1,2}[-/]\w{3}[-/]\d{4}|(?:DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)'
)
# "INFO: GET /cart 500 Internal Server Error" repeats an error that has its own lines.
_QUIET_LEVEL = re.compile(
    r'^(?:\S+\s+){0,3}\[?(?:INFO|DEBUG|TRACE)\b|"level":\s*(?:"(?:info|debug|trace)"|[123]0\b)'
)
_CARET_UNDERLINE = re.compile(r'^\s*[\^~][\s^~]*$')
_TRACEBACK_LINE = re.compile(r'^\s*Traceback\b')
_FILE_FRAME = re.compile(r'^\s*File\s+["\']')
_CHAINED = re.compile(
    r'^(?:During handling of the above exception|The above exception was the direct cause)'
)
# SQLAlchemy prints these under the exception line.
_EXCEPTION_DETAILS = re.compile(r'^(?:\[SQL: |\[parameters: |\(Background on this error at: )')
_PHP_STACK_HEADER = re.compile(r'^Stack trace\s*:', re.IGNORECASE)
_PHP_FRAME = re.compile(r'^#\d+\s+')
_PHP_THROWN_IN = re.compile(r'^thrown\s+in\s+', re.IGNORECASE)
_NODE_AT_FRAME = re.compile(r'^\s+at\s.*(?::\d+|<anonymous>|\(native\))')
# Node.js prints "/app/file.js:12", the source line and a caret above an uncaught error.
_CRASH_SITE = re.compile(r'^(?:(?:file://)?((?:/|[A-Za-z]:[\\/])\S.*)|\S+):(\d+)$')
_JSON_ERROR_KEYS = ('err', 'error', 'exception')
_JSON_STACK_KEYS = ('stack', 'stack_trace', 'stacktrace', 'exc_info', 'exc_text', 'exception', 'traceback')

# How far below its first line the stack of a multi-line message may start.
_MAX_MESSAGE_LINES = 40

# Force-flush held fragments so a never-completed block still ingests.
DEFAULT_INCOMPLETE_HOLD_SECONDS = 2.0
DEFAULT_MAX_PENDING_LINES = 500


def _next_state(state: str, line: str) -> str:
    """What an event holds after ``line``.

    '' nothing, 'log' a log line, 'header' an exception without its stack, 'frames' a Node.js
    stack, 'python' / 'php' an open stack, 'python_end' / 'php_end' a complete one,
    'python_chain' the text that announces one more traceback of the same error.
    """
    stripped = line.strip()
    if not stripped:
        return state
    if _TRACEBACK_LINE.match(line) or _FILE_FRAME.match(line):
        return 'python'
    if state == 'python':
        return state if line[0] in ' \t' or _CARET_UNDERLINE.match(stripped) else 'python_end'
    if state in ('python_end', 'python_chain'):
        return 'python_chain' if _CHAINED.match(stripped) else state
    if _PHP_THROWN_IN.match(stripped) or (_PHP_FRAME.match(stripped) and '{main}' in stripped):
        return 'php_end'
    if _PHP_STACK_HEADER.match(stripped) or _PHP_FRAME.match(stripped):
        return state if state == 'php_end' else 'php'
    if _NODE_AT_FRAME.match(line):
        return 'frames'
    if state in ('', 'log'):
        named = _EXCEPTION_LINE.match(line) or _EXCEPTION_IN_LINE.search(line)
        return 'header' if named else 'log'
    return state


def looks_incomplete_error_block(lines: List[str]) -> bool:
    """Return True when ``lines`` look like a truncated multi-line error."""
    state = ''
    for line in lines:
        state = _next_state(state, line)
    if state == 'python_end':
        # A blank line may announce the next traceback of the same error.
        return not lines[-1].strip()
    return state in ('header', 'python', 'python_chain', 'php')


def _stack_follows(lines: List[str], index: int, at_end: bool) -> bool:
    """True when the message goes on until a Node.js stack. ``at_end``: the answer when the text ends first."""
    for line in lines[index:index + _MAX_MESSAGE_LINES]:
        if _NODE_AT_FRAME.match(line):
            return True
        if _EXCEPTION_LINE.match(line) or _LOG_LINE.match(line) or _TRACEBACK_LINE.match(line):
            return False
    return at_end and index + _MAX_MESSAGE_LINES >= len(lines)


def _is_above_stack(lines: List[str], index: int) -> bool:
    """True for the first line of an error whose name does not say so, such as ``NotFound: x``."""
    if lines[index][:1] in (' ', '\t'):
        return False
    follow = lines[index + 1:index + 1 + (_MAX_MESSAGE_LINES if _ANY_NAME_LINE.match(lines[index]) else 1)]
    for line in follow:
        if _NODE_AT_FRAME.match(line):
            return True
        if not line.strip() or line[0] in ' \t' or _EXCEPTION_LINE.match(line) or _LOG_LINE.match(line):
            return False
    return False


def _continues(state: str, current: List[str], lines: List[str], index: int, hold: bool) -> bool:
    line = lines[index]
    stripped = line.strip()
    if not stripped:
        if state == 'python_end':
            following = next((ln.strip() for ln in lines[index + 1:] if ln.strip()), None)
            return hold if following is None else bool(_CHAINED.match(following))
        if state == 'header':
            return _stack_follows(lines, index + 1, hold)
        return state in ('python', 'python_chain')
    if _TRACEBACK_LINE.match(line):
        return state in ('log', 'header', 'python_chain')
    if _LOG_LINE.match(line):
        return False
    if line[0] in ' \t' or state in ('python', 'python_chain') or _CARET_UNDERLINE.match(stripped):
        return True
    if state == 'python_end':
        return bool(_EXCEPTION_DETAILS.match(stripped) or _CHAINED.match(stripped))
    if stripped[0] == '#' or _PHP_STACK_HEADER.match(stripped) or _PHP_THROWN_IN.match(stripped):
        return True
    if stripped.startswith(('at ', 'Caused by:')):
        return True
    if state == 'frames':
        return stripped[0] in '})]'  # The end of the error's own properties.
    if _EXCEPTION_LINE.match(line):
        return state == 'log' or (state == 'header' and not _EXCEPTION_LINE.match(current[0]))
    if state == 'header':
        return _stack_follows(lines, index, hold)
    # asyncio puts a "future: <Task ...>" line between its log line and the traceback.
    traceback_next = index + 1 < len(lines) and bool(_TRACEBACK_LINE.match(lines[index + 1]))
    return state == 'log' and (traceback_next or _is_above_stack(lines, index))


def _starts(lines: List[str], index: int) -> bool:
    line = lines[index]
    # Stack frames alone are the rest of an event that was already sent.
    if _NODE_AT_FRAME.match(line) or _PHP_FRAME.match(line.strip()):
        return False
    return bool(
        _FILE_FRAME.match(line)
        or _EXCEPTION_LINE.match(line)
        or (_ERROR_WORD.search(line) and (_EXCEPTION_IN_LINE.search(line) or not _QUIET_LEVEL.search(line)))
        or _is_above_stack(lines, index)
    )


def _crash_preamble_end(lines: List[str], index: int) -> Optional[int]:
    """Index after the source line and caret that Node.js prints above an uncaught error."""
    if not _CRASH_SITE.match(lines[index].strip()):
        return None
    for i in range(index + 1, min(index + 5, len(lines))):
        if _CARET_UNDERLINE.match(lines[i].strip()):
            return i + 1
    return None


def _json_stack(line: str) -> Optional[str]:
    """The stack trace in a JSON log line (pino, winston, structlog, python-json-logger)."""
    if not line.startswith('{'):
        return None
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    for holder in [entry] + [entry.get(key) for key in _JSON_ERROR_KEYS]:
        for key in _JSON_STACK_KEYS if isinstance(holder, dict) else ():
            text = holder.get(key)
            if isinstance(text, str) and any(
                _NODE_AT_FRAME.match(ln) or _FILE_FRAME.match(ln) for ln in text.split('\n')
            ):
                return text
    return None


def _event_text(current: List[str], crash_site: Optional[str]) -> str:
    """The event. The stack of a syntax error does not name the broken file: its crash site does."""
    lines = list(current)
    match = _CRASH_SITE.match(crash_site.strip()) if crash_site else None
    if match and match.group(1) and lines[0].startswith('SyntaxError'):
        lines.insert(1, f'    at {match.group(1)}:{match.group(2)}\n')
    return ''.join(lines)


def extract_error_events(
    lines: List[str],
    *,
    hold_incomplete: bool = True,
) -> Tuple[List[str], List[str]]:
    """
    Extract multi-line error events.

    Returns ``(complete_events, leftover_lines)``. When ``hold_incomplete`` is
    True, a trailing incomplete traceback / stack is returned in leftover
    instead of being emitted as a truncated event.
    """
    events: List[str] = []
    current: List[str] = []
    state = ''
    # Line that holds the crash site of the error being read or about to come.
    site: Optional[int] = None
    skip_until = 0

    for index, line in enumerate(lines):
        if index < skip_until:
            continue
        stripped = line.strip()
        json_stack = _json_stack(stripped)
        if current:
            if not json_stack and _continues(state, current, lines, index, hold_incomplete):
                current.append(line)
                state = _next_state(state, line)
                continue
            events.append(_event_text(current, None if site is None else lines[site]))
            current, state, site = [], '', None
        if json_stack:
            events.append(json_stack)
            continue
        if not stripped:
            continue
        preamble_end = _crash_preamble_end(lines, index)
        if preamble_end:
            site, skip_until = index, preamble_end
        elif _starts(lines, index):
            current, state = [line], _next_state('', line)
        else:
            site = None

    if hold_incomplete and (looks_incomplete_error_block(current) if current else site is not None):
        return events, (lines[site:skip_until] if site is not None else []) + current
    if current:
        events.append(_event_text(current, None if site is None else lines[site]))
    return events, []


class IncompleteLogCarry:
    """Per-path carry buffer for incomplete multi-line log events."""

    def __init__(
        self,
        hold_seconds: float = DEFAULT_INCOMPLETE_HOLD_SECONDS,
        max_pending_lines: int = DEFAULT_MAX_PENDING_LINES,
    ) -> None:
        self.hold_seconds = float(hold_seconds)
        self.max_pending_lines = int(max_pending_lines)
        self._pending: Dict[str, List[str]] = {}
        self._since: Dict[str, float] = {}

    def clear(self, path: str) -> None:
        self._pending.pop(path, None)
        self._since.pop(path, None)

    def pending_lines(self, path: str) -> List[str]:
        return list(self._pending.get(path, []))

    def ingest_new_lines(
        self,
        path: str,
        new_lines: List[str],
        *,
        now: Optional[float] = None,
    ) -> List[str]:
        """
        Merge ``new_lines`` with any held fragment for ``path``.

        Returns complete events only. Incomplete trailing blocks stay buffered
        until closed, aged past ``hold_seconds``, or oversized.
        """
        now = time.time() if now is None else float(now)
        pending = self._pending.get(path, [])
        combined = list(pending) + list(new_lines)
        if not combined:
            return []

        force = False
        if path in self._since and (now - self._since[path]) >= self.hold_seconds:
            force = True
        if len(combined) >= self.max_pending_lines:
            force = True

        events, leftover = extract_error_events(combined, hold_incomplete=not force)
        if leftover:
            self._pending[path] = leftover
            if events or path not in self._since:
                self._since[path] = now
        else:
            self.clear(path)
        return events
