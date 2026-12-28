/**
 * Shared connector contract (tests/fixtures/connector_contract.json), same cases as the
 * PHP, WordPress and Python connectors.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const contract = require('../../../tests/fixtures/connector_contract.json');

const TMP = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'patcherly-contract-')));
process.env.PATCHERLY_TARGET_ROOTS = TMP;
test.after(() => fs.rmSync(TMP, { recursive: true, force: true }));

const { extractErrorEvents } = require('../lib/error_event_extract.js');
const { shouldSkipLogLineForIngest } = require('../lib/ingest_severity.js');
const { extractSourceLocation, readFileContextExcerpt } = require('../lib/fileContextReader.js');
const { PatchApplicator } = require('../patch_applicator.js');
const { QueueManager, classifyIngestStatus } = require('../queue_manager.js');

for (const c of contract.excerpts) {
    test(`excerpt: ${c.name}`, () => {
        const file = path.join(TMP, 'excerpt.txt');
        fs.writeFileSync(file, c.lines.join('\n'));
        const out = readFileContextExcerpt(file, c.line_number, c.context_lines);
        assert.equal(out.start_line, c.start_line);
        assert.equal(out.end_line, c.end_line);
        assert.deepEqual(out.redacted_ranges, c.redacted_ranges);
        for (const secret of c.secrets) assert.ok(!out.content.includes(secret), secret);
    });
}

for (const c of contract.log_events) {
    test(`log events: ${c.name}`, () => {
        const { events, leftover } = extractErrorEvents(c.lines);
        assert.deepEqual(leftover, []);
        assert.equal(events.length, c.events.length, JSON.stringify(events));
        c.events.forEach((expected, i) => {
            assert.deepEqual(extractSourceLocation(events[i]), { path: expected.path, line: expected.line });
            for (const text of expected.contains) assert.ok(events[i].includes(text), events[i]);
            assert.ok(!shouldSkipLogLineForIngest(events[i]), `dropped as noise: ${events[i]}`);
        });
    });
}

test('errors queued during a drain are kept', async () => {
    const queue = new QueueManager(path.join(TMP, 'busy.jsonl'));
    await queue.enqueue({ log_line: 'first' });
    const seen = [];
    const process = async (payload) => {
        seen.push(payload.log_line);
        if (payload.log_line === 'first') await queue.enqueue({ log_line: 'second' });
        return true;
    };
    await queue.drainQueue(process);
    await queue.drainQueue(process);
    assert.deepEqual(seen, ['first', 'second']);
    assert.ok(!fs.existsSync(queue.queuePath));
});

test('ingest status outcomes', () => {
    for (const [status, outcome] of Object.entries(contract.ingest_status_outcomes)) {
        assert.equal(classifyIngestStatus(Number(status)), outcome, status);
    }
});

test('undelivered items are kept through an outage, then given up', async () => {
    const { failed_tries_kept, max_wait_seconds, give_up_after_seconds } = contract.queue_retry;
    const queuePath = path.join(TMP, 'queue.jsonl');
    const queue = new QueueManager(queuePath);
    await queue.enqueue({ log_line: 'boom' });
    const rewrite = (change) => {
        const item = { ...JSON.parse(fs.readFileSync(queuePath, 'utf8')), ...change };
        fs.writeFileSync(queuePath, JSON.stringify(item) + '\n');
    };
    for (let i = 0; i < failed_tries_kept; i++) {
        const result = i % 2 ? async () => 'server_error' : async () => { throw new Error('offline'); };
        await queue.drainQueue(result);
        const item = JSON.parse(fs.readFileSync(queuePath, 'utf8'));
        assert.ok(item._next_retry_at - Date.now() / 1000 <= max_wait_seconds);
        rewrite({ _next_retry_at: 0 });
    }
    rewrite({ _first_failed_at: Date.now() / 1000 - give_up_after_seconds });
    await queue.drainQueue(async () => 'server_error');
    assert.ok(!fs.existsSync(queuePath));
    assert.ok(fs.readFileSync(path.join(TMP, 'queue.dlq.jsonl'), 'utf8').includes('boom'));
});

for (const c of contract.patches) {
    test(`patch: ${c.name}`, async () => {
        const file = path.join(TMP, 'f.txt');
        fs.writeFileSync(file, c.original);
        const applicator = new PatchApplicator();
        const apply = () => applicator.applyPatch(applicator.parsePatch(c.patch)[0], file);
        const result = await apply();
        assert.equal(result.reason, c.reason, result.message);
        assert.equal(result.success, !c.reason, result.message);
        assert.equal(result.message.includes('already applied'), Boolean(c.already_applied), result.message);
        assert.equal(fs.readFileSync(file, 'utf8'), c.expected);
        if (!c.unproven_retry) {
            await apply();
            assert.equal(fs.readFileSync(file, 'utf8'), c.expected, 'applied twice');
        }
    });
}

test('a rejected patch restores the file and frees its lock', async () => {
    const file = path.join(TMP, 'app.js');
    const original = 'const a = 1;\r\nconst b = 2;\r\n';
    fs.writeFileSync(file, original);
    const applicator = new PatchApplicator();
    const broken = '--- a/app.js\n+++ b/app.js\n@@ -1,2 +1,2 @@\n const a = 1;\n-const b = 2;\n+const b = ;\n';
    assert.equal((await applicator.applyPatch(applicator.parsePatch(broken)[0], file)).success, false);
    assert.equal(fs.readFileSync(file, 'utf8'), original);
    const good = broken.replace('b = ;', 'b = 3;');
    const result = await applicator.applyPatch(applicator.parsePatch(good)[0], file);
    assert.equal(result.success, true, result.message);
});

test('a lock file that cannot be removed does not fail the work done under it', async () => {
    const { acquireLock, releaseLock } = require('../lib/pidLock.js');
    const promises = require('fs/promises');
    const lock = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'lock-')), 'a.js.lock');
    const rm = promises.rm;
    assert.equal(await acquireLock(lock), true);
    promises.rm = async () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); };
    try {
        await releaseLock(lock);
    } finally {
        promises.rm = rm;
    }
    assert.equal(await acquireLock(lock), true, 'the leftover is taken over');
    await releaseLock(lock);
});

test('a lock left by a dead process is taken over, a live one is respected', async () => {
    const { acquireLock, releaseLock } = require('../lib/pidLock.js');
    const lock = path.join(TMP, 'x.lock');
    const gone = require('child_process').spawnSync(process.execPath, ['-e', '0']).pid;
    fs.writeFileSync(lock, `${gone}\n`);
    assert.equal(await acquireLock(lock), true);
    assert.equal(await acquireLock(lock), false);
    await releaseLock(lock);
    fs.writeFileSync(lock, `${process.ppid}\n`);
    assert.equal(await acquireLock(lock), false);
    await releaseLock(lock);
    assert.ok(fs.existsSync(lock), 'a lock we do not own stays');
});
