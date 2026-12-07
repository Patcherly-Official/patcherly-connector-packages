'use strict';

/**
 * Log history summary (first-run setup "What already happened").
 *
 * After pairing the agent reads the end of each monitored log once, keeps the
 * error lines of the last N days, groups them here and sends one summary
 * (POST /v1/targets/{id}/history-summary). Nothing from it is ingested as an
 * error. Pure helpers; the agent does the HTTP. Same rules as the WordPress
 * plugin (includes/monitoring/history_summary.php) and the PHP / Python agents.
 */

const fs = require('fs');
const { extractSourceLocation } = require('./fileContextReader.js');

const LEVEL_RANK = { fatal: 0, error: 1, warning: 2, deprecated: 3, notice: 4 };
const TS_RE = /^\[([^\]]+)\]\s*|^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s*/;
const PHP_LEVEL_RE = /^(?:PHP\s+)?(Recoverable fatal error|Fatal error|Parse error|Warning|Deprecated|Notice)\s*:\s*/i;
// Logger prefixes: "production.ERROR: ", "ERROR:root:", "ERROR " (upper case), "[error] ".
const LOGGER_LEVEL_RE = /^(?:\w+\.)?(EMERGENCY|ALERT|CRITICAL|FATAL|ERROR|WARNING|WARN|NOTICE|DEPRECATED)(?::\w+:\s*|:\s*|\s+)/;
const BRACKET_LEVEL_RE = /^\[(emerg|alert|crit|critical|fatal|error|warn|warning|notice|deprecated)\]\s*/i;

function levelOf(word) {
    const w = String(word || '').toLowerCase();
    if (/fatal|parse|emerg|alert|crit/.test(w)) return 'fatal';
    if (w.startsWith('warn')) return 'warning';
    if (w === 'deprecated') return 'deprecated';
    if (w === 'notice') return 'notice';
    return 'error';
}

/** One error event to { ts, level, message, file, line }, or null when it is not an error. */
function parseHistoryEvent(event) {
    const lines = String(event || '').split(/\r?\n/);
    let first = (lines[0] || '').trim();
    if (!first) return null;
    let ts = null;
    const tm = first.match(TS_RE);
    const parsed = tm ? Date.parse(String(tm[1] || tm[2]).replace(',', '.')) : NaN;
    if (Number.isFinite(parsed)) {
        ts = parsed;
        first = first.slice(tm[0].length);
    }
    let level = null;
    let message = first;
    const php = first.match(PHP_LEVEL_RE);
    const logger = php ? null : first.match(LOGGER_LEVEL_RE) || first.match(BRACKET_LEVEL_RE);
    if (php) {
        level = levelOf(php[1]);
        message = first.slice(php[0].length);
    } else if (logger) {
        level = levelOf(logger[1]);
        message = first.slice(logger[0].length);
    } else if (/\b(error|exception|traceback)\b/i.test(first)) {
        level = /\b(uncaught|unhandled)\b/i.test(first) ? 'fatal' : 'error';
    }
    if (!level) return null;
    // A traceback's first line says nothing: use its exception line.
    if (/^Traceback\b/i.test(message)) {
        const exc = lines.map((l) => l.trim()).reverse().find((l) => /^[\w.]+(?:Error|Exception)\b/.test(l));
        if (exc) message = exc;
    }
    message = message
        .replace(/\s+in\s+(?:\/|[A-Za-z]:[\\/])\S+?(?::\d+|\s+on line\s+\d+).*$/i, '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 500);
    if (!message) return null;
    const loc = extractSourceLocation(event);
    return { ts, level, message, file: loc.path || null, line: loc.line != null ? Number(loc.line) : null };
}

/** Groups (fatal first, then by count) of the events newer than sinceMs. */
function groupHistoryEvents(events, sinceMs, maxGroups = 200) {
    const groups = new Map();
    for (const event of events) {
        const p = parseHistoryEvent(event);
        if (!p || (p.ts != null && p.ts < sinceMs)) continue;
        const key = [p.level, p.message, p.file, p.line].join('\0');
        const seen = p.ts != null ? new Date(p.ts).toISOString() : null;
        let g = groups.get(key);
        if (!g) {
            g = { level: p.level, message: p.message, file: p.file, line: p.line, count: 0, first_seen: seen, last_seen: seen };
            groups.set(key, g);
        }
        g.count += 1;
        if (seen && (!g.first_seen || seen < g.first_seen)) g.first_seen = seen;
        if (seen && (!g.last_seen || seen > g.last_seen)) g.last_seen = seen;
    }
    return [...groups.values()]
        .sort((a, b) => LEVEL_RANK[a.level] - LEVEL_RANK[b.level] || b.count - a.count)
        .slice(0, Math.max(0, maxGroups));
}

/** Text of the last maxBytes of a log file, without its first partial line. */
function readLogTail(absPath, maxBytes) {
    if (maxBytes <= 0) return '';
    let fd;
    try {
        const size = fs.statSync(absPath).size;
        if (size <= 0) return '';
        const start = Math.max(0, size - maxBytes);
        const buf = Buffer.alloc(size - start);
        fd = fs.openSync(absPath, 'r');
        fs.readSync(fd, buf, 0, buf.length, start);
        const text = buf.toString('utf8');
        if (start === 0) return text;
        const nl = text.indexOf('\n');
        return nl === -1 ? '' : text.slice(nl + 1);
    } catch (_) {
        return '';
    } finally {
        if (fd !== undefined) fs.closeSync(fd);
    }
}

module.exports = { parseHistoryEvent, groupHistoryEvents, readLogTail };
