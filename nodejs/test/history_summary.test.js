'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseHistoryEvent, groupHistoryEvents, readLogTail } = require('../lib/history_summary');

const NOW = Date.parse('2026-12-07T10:00:00Z');
const DAY = 86400000;
const iso = (ms) => new Date(ms).toISOString();

test('parses Node, Python and PHP error lines', () => {
    const node = parseHistoryEvent(
        `${iso(NOW - 3600000)} ERROR TypeError: Cannot read properties of undefined (reading 'price')\n    at total (/app/src/cart.js:12:30)`,
    );
    assert.equal(node.level, 'error');
    assert.match(node.message, /^TypeError: Cannot read properties/);
    assert.equal(node.file, '/app/src/cart.js');
    assert.equal(node.line, 12);

    const py = parseHistoryEvent(
        'Traceback (most recent call last):\n  File "/app/shop/cart.py", line 12, in total\n    return shop_total(items)\nNameError: name \'shop_total\' is not defined',
    );
    assert.equal(py.level, 'error');
    assert.equal(py.message, "NameError: name 'shop_total' is not defined");
    assert.equal(py.line, 12);

    const php = parseHistoryEvent('[07-Dec-2026 09:00:00 UTC] PHP Fatal error:  Allowed memory size exhausted in /var/www/app/query.php on line 210');
    assert.equal(php.level, 'fatal');
    assert.equal(php.message, 'Allowed memory size exhausted');
    assert.ok(php.ts > 0);

    assert.equal(parseHistoryEvent('[error] upstream timed out').level, 'error');
    assert.equal(parseHistoryEvent('WARNING:root:disk almost full').level, 'warning');
    assert.equal(parseHistoryEvent('Server listening on 3000'), null);
});

test('groups by level, message and location within the window', () => {
    const line = (ms, text) => `${iso(ms)} ${text}`;
    const fatal = 'FATAL Uncaught Error: boom\n    at run (/app/a.js:3:1)';
    const groups = groupHistoryEvents(
        [
            line(NOW - 2 * DAY, 'WARNING slow query'),
            line(NOW - 3600000, fatal),
            line(NOW - 7200000, fatal),
            line(NOW - 40 * DAY, 'ERROR too old'),
        ],
        NOW - 30 * DAY,
    );
    assert.equal(groups.length, 2);
    assert.equal(groups[0].level, 'fatal');
    assert.equal(groups[0].count, 2);
    assert.equal(groups[0].first_seen, iso(NOW - 7200000));
    assert.equal(groups[0].last_seen, iso(NOW - 3600000));
    assert.equal(groups[1].level, 'warning');
    assert.equal(groupHistoryEvents([line(NOW, 'ERROR a'), line(NOW, 'ERROR b')], 0, 1).length, 1);
});

test('reads the tail without the first partial line', () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'hist-')), 'app.log');
    fs.writeFileSync(file, 'first line\nERROR second\nERROR third\n');
    assert.equal(readLogTail(file, 25), 'ERROR third\n');
    assert.equal(readLogTail(file, 1000), 'first line\nERROR second\nERROR third\n');
    assert.equal(readLogTail(path.join(path.dirname(file), 'missing.log'), 100), '');
});
