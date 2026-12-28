'use strict';

/**
 * Multi-line log error event extraction with incomplete-block carry.
 * Mirrors connectors/python/lib/error_event_extract.py
 */

const EXCEPTION_NAME = '(?:Error|Exception|Rejection)(?: \\[[\\w-]+\\])?';
// An exception that starts its line: "ValueError: bad", "TypeError [ERR_X]: bad", "AssertionError".
const EXCEPTION_LINE = new RegExp(
  `^\\s*\\[?(?:Uncaught\\s+|Unhandled\\s+)?(?:[A-Za-z_$][\\w$]*\\.)*[\\w$]*${EXCEPTION_NAME}(?::|\\]?\\s*$)`
);
const EXCEPTION_IN_LINE = new RegExp(`${EXCEPTION_NAME}\\s*:`);
const ANY_NAME_LINE = /^[A-Za-z_$][\w$.]*(?: \[[\w-]+\])?:\s/;
const ERROR_WORD =
  /\b(error|exception|traceback|fatal|critical|failed|failure|rejection)\b|^PHP\s+(?:Warning|Notice|Deprecated)\b/i;
const LOG_LINE =
  /^(?:\[?\d{4}-\d{2}-\d{2}[T ]|\[\d{1,2}[-/]\w{3}[-/]\d{4}|(?:DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)/;
// "INFO: GET /cart 500 Internal Server Error" repeats an error that has its own lines.
const QUIET_LEVEL =
  /^(?:\S+\s+){0,3}\[?(?:INFO|DEBUG|TRACE)\b|"level":\s*(?:"(?:info|debug|trace)"|[123]0\b)/;
const CARET_UNDERLINE = /^\s*[\^~][\s^~]*$/;
const TRACEBACK_LINE = /^\s*Traceback\b/;
const FILE_FRAME = /^\s*File\s+["']/;
const CHAINED = /^(?:During handling of the above exception|The above exception was the direct cause)/;
// SQLAlchemy prints these under the exception line.
const EXCEPTION_DETAILS = /^(?:\[SQL: |\[parameters: |\(Background on this error at: )/;
const PHP_STACK_HEADER = /^Stack trace\s*:/i;
const PHP_FRAME = /^#\d+\s+/;
const PHP_THROWN_IN = /^thrown\s+in\s+/i;
const NODE_AT_FRAME = /^\s+at\s.*(?::\d+|<anonymous>|\(native\))/;
// Node.js prints "/app/file.js:12", the source line and a caret above an uncaught error.
const CRASH_SITE = /^(?:(?:file:\/\/)?((?:\/|[A-Za-z]:[\\/])\S.*)|\S+):(\d+)$/;
const JSON_ERROR_KEYS = ['err', 'error', 'exception'];
const JSON_STACK_KEYS = ['stack', 'stack_trace', 'stacktrace', 'exc_info', 'exc_text', 'exception', 'traceback'];

/** How far below its first line the stack of a multi-line message may start. */
const MAX_MESSAGE_LINES = 40;

const DEFAULT_INCOMPLETE_HOLD_SECONDS = 2.0;
const DEFAULT_MAX_PENDING_LINES = 500;

const isIndented = (line) => line[0] === ' ' || line[0] === '\t';

/**
 * What an event holds after `line`: '' nothing, 'log' a log line, 'header' an exception without
 * its stack, 'frames' a Node.js stack, 'python' / 'php' an open stack, 'python_end' / 'php_end' a
 * complete one, 'python_chain' the text that announces one more traceback of the same error.
 */
function nextState(state, line) {
  const stripped = line.trim();
  if (!stripped) return state;
  if (TRACEBACK_LINE.test(line) || FILE_FRAME.test(line)) return 'python';
  if (state === 'python') {
    return isIndented(line) || CARET_UNDERLINE.test(stripped) ? state : 'python_end';
  }
  if (state === 'python_end' || state === 'python_chain') {
    return CHAINED.test(stripped) ? 'python_chain' : state;
  }
  if (PHP_THROWN_IN.test(stripped) || (PHP_FRAME.test(stripped) && stripped.includes('{main}'))) return 'php_end';
  if (PHP_STACK_HEADER.test(stripped) || PHP_FRAME.test(stripped)) return state === 'php_end' ? state : 'php';
  if (NODE_AT_FRAME.test(line)) return 'frames';
  if (state === '' || state === 'log') {
    return EXCEPTION_LINE.test(line) || EXCEPTION_IN_LINE.test(line) ? 'header' : 'log';
  }
  return state;
}

function looksIncompleteErrorBlock(lines) {
  if (!lines || !lines.length) return false;
  const state = lines.reduce(nextState, '');
  // A blank line may announce the next traceback of the same error.
  if (state === 'python_end') return !lines[lines.length - 1].trim();
  return ['header', 'python', 'python_chain', 'php'].includes(state);
}

/** True when the message goes on until a Node.js stack. `atEnd`: the answer when the text ends first. */
function stackFollows(lines, index, atEnd) {
  for (const line of lines.slice(index, index + MAX_MESSAGE_LINES)) {
    if (NODE_AT_FRAME.test(line)) return true;
    if (EXCEPTION_LINE.test(line) || LOG_LINE.test(line) || TRACEBACK_LINE.test(line)) return false;
  }
  return atEnd && index + MAX_MESSAGE_LINES >= lines.length;
}

/** True for the first line of an error whose name does not say so, such as `NotFound: x`. */
function isAboveStack(lines, index) {
  if (isIndented(lines[index])) return false;
  const follow = ANY_NAME_LINE.test(lines[index]) ? MAX_MESSAGE_LINES : 1;
  for (const line of lines.slice(index + 1, index + 1 + follow)) {
    if (NODE_AT_FRAME.test(line)) return true;
    if (!line.trim() || isIndented(line) || EXCEPTION_LINE.test(line) || LOG_LINE.test(line)) return false;
  }
  return false;
}

function continues(state, current, lines, index, hold) {
  const line = lines[index];
  const stripped = line.trim();
  if (!stripped) {
    if (state === 'python_end') {
      const following = lines.slice(index + 1).find((ln) => ln.trim());
      return following === undefined ? hold : CHAINED.test(following.trim());
    }
    if (state === 'header') return stackFollows(lines, index + 1, hold);
    return state === 'python' || state === 'python_chain';
  }
  if (TRACEBACK_LINE.test(line)) return ['log', 'header', 'python_chain'].includes(state);
  if (LOG_LINE.test(line)) return false;
  if (isIndented(line) || state === 'python' || state === 'python_chain' || CARET_UNDERLINE.test(stripped)) return true;
  if (state === 'python_end') return EXCEPTION_DETAILS.test(stripped) || CHAINED.test(stripped);
  if (stripped[0] === '#' || PHP_STACK_HEADER.test(stripped) || PHP_THROWN_IN.test(stripped)) return true;
  if (stripped.startsWith('at ') || stripped.startsWith('Caused by:')) return true;
  if (state === 'frames') return '})]'.includes(stripped[0]); // The end of the error's own properties.
  if (EXCEPTION_LINE.test(line)) {
    return state === 'log' || (state === 'header' && !EXCEPTION_LINE.test(current[0]));
  }
  if (state === 'header') return stackFollows(lines, index, hold);
  // asyncio puts a "future: <Task ...>" line between its log line and the traceback.
  const tracebackNext = index + 1 < lines.length && TRACEBACK_LINE.test(lines[index + 1]);
  return state === 'log' && (tracebackNext || isAboveStack(lines, index));
}

function starts(lines, index) {
  const line = lines[index];
  // Stack frames alone are the rest of an event that was already sent.
  if (NODE_AT_FRAME.test(line) || PHP_FRAME.test(line.trim())) return false;
  const saysError = ERROR_WORD.test(line) && (EXCEPTION_IN_LINE.test(line) || !QUIET_LEVEL.test(line));
  return FILE_FRAME.test(line) || EXCEPTION_LINE.test(line) || saysError || isAboveStack(lines, index);
}

/** Index after the source line and caret that Node.js prints above an uncaught error, or 0. */
function crashPreambleEnd(lines, index) {
  if (!CRASH_SITE.test(lines[index].trim())) return 0;
  for (let i = index + 1; i < Math.min(index + 5, lines.length); i++) {
    if (CARET_UNDERLINE.test(lines[i].trim())) return i + 1;
  }
  return 0;
}

/** The stack trace in a JSON log line (pino, winston, structlog, python-json-logger), or null. */
function jsonStack(line) {
  if (!line.startsWith('{')) return null;
  let entry;
  try {
    entry = JSON.parse(line);
  } catch {
    return null;
  }
  for (const holder of [entry, ...JSON_ERROR_KEYS.map((key) => entry[key])]) {
    if (!holder || typeof holder !== 'object') continue;
    for (const key of JSON_STACK_KEYS) {
      const text = holder[key];
      if (typeof text !== 'string') continue;
      if (text.split('\n').some((ln) => NODE_AT_FRAME.test(ln) || FILE_FRAME.test(ln))) return text;
    }
  }
  return null;
}

/** The event. The stack of a syntax error does not name the broken file: its crash site does. */
function eventText(current, crashSite) {
  const lines = current.slice();
  const match = crashSite ? CRASH_SITE.exec(crashSite.trim()) : null;
  if (match && match[1] && lines[0].startsWith('SyntaxError')) lines.splice(1, 0, `    at ${match[1]}:${match[2]}`);
  return lines.join('\n');
}

function extractErrorEvents(rawLines, { holdIncomplete = true } = {}) {
  const lines = rawLines.map((ln) => String(ln).replace(/\r?\n$/, ''));
  const events = [];
  let current = [];
  let state = '';
  // Line that holds the crash site of the error being read or about to come.
  let site = null;
  let skipUntil = 0;

  for (let index = 0; index < lines.length; index++) {
    if (index < skipUntil) continue;
    const line = lines[index];
    const stripped = line.trim();
    const stack = jsonStack(stripped);
    if (current.length) {
      if (!stack && continues(state, current, lines, index, holdIncomplete)) {
        current.push(line);
        state = nextState(state, line);
        continue;
      }
      events.push(eventText(current, site === null ? null : lines[site]));
      current = [];
      state = '';
      site = null;
    }
    if (stack) {
      events.push(stack);
      continue;
    }
    if (!stripped) continue;
    const preambleEnd = crashPreambleEnd(lines, index);
    if (preambleEnd) {
      site = index;
      skipUntil = preambleEnd;
    } else if (starts(lines, index)) {
      current = [line];
      state = nextState('', line);
    } else {
      site = null;
    }
  }

  if (holdIncomplete && (current.length ? looksIncompleteErrorBlock(current) : site !== null)) {
    return { events, leftover: (site === null ? [] : lines.slice(site, skipUntil)).concat(current) };
  }
  if (current.length) events.push(eventText(current, site === null ? null : lines[site]));
  return { events, leftover: [] };
}

class IncompleteLogCarry {
  constructor({
    holdSeconds = DEFAULT_INCOMPLETE_HOLD_SECONDS,
    maxPendingLines = DEFAULT_MAX_PENDING_LINES,
  } = {}) {
    this.holdSeconds = Number(holdSeconds);
    this.maxPendingLines = Number(maxPendingLines);
    this._pending = new Map();
    this._since = new Map();
  }

  clear(path) {
    this._pending.delete(path);
    this._since.delete(path);
  }

  ingestNewLines(path, newLines, now = Date.now() / 1000) {
    const pending = this._pending.get(path) || [];
    const combined = pending.concat(newLines || []);
    if (!combined.length) return [];

    let force = false;
    if (this._since.has(path) && now - this._since.get(path) >= this.holdSeconds) {
      force = true;
    }
    if (combined.length >= this.maxPendingLines) force = true;

    const { events, leftover } = extractErrorEvents(combined, {
      holdIncomplete: !force,
    });
    if (leftover.length) {
      this._pending.set(path, leftover);
      if (events.length || !this._since.has(path)) this._since.set(path, now);
    } else {
      this.clear(path);
    }
    return events;
  }
}

module.exports = {
  extractErrorEvents,
  looksIncompleteErrorBlock,
  IncompleteLogCarry,
  DEFAULT_INCOMPLETE_HOLD_SECONDS,
  DEFAULT_MAX_PENDING_LINES,
};
