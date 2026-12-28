/**
 * agent_flow.test.js
 *
 * How the running agent reads logs, queues, applies and rolls back, against a local mock API.
 * Same cases as connectors/python/tests/agent_flow_test.py.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('crypto');

const ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'patcherly-node-flow-')));
const SITE = path.join(ROOT, 'site');
const LOG = path.join(ROOT, 'error.log');
const QUEUE = path.join(ROOT, 'queue.jsonl');
fs.mkdirSync(SITE);
fs.writeFileSync(LOG, '');
fs.writeFileSync(path.join(ROOT, 'ids.json'), JSON.stringify({ tenant_id: '1', target_id: '2' }));
fs.writeFileSync(path.join(ROOT, 'credentials.json'), JSON.stringify({
    access_token: 'a', refresh_token: 'r', expires_at: new Date(Date.now() + 3600e3).toISOString(),
    hmac_secret: 'a'.repeat(64), hmac_secret_id: 'k', target_id: '2', tenant_id: '1',
}), { mode: 0o600 });

const TRACE = "TypeError: Cannot read properties of undefined (reading 'reduce')\n    at total (/app/lib/cart.js:2:22)\n";
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Answers per path ending: [status, body], or null to drop the connection. */
let answers = {};
let requests = [];
let agent;

const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', async () => {
        const { pathname } = new URL(req.url, 'http://x');
        requests.push({ pathname, body: body ? JSON.parse(body) : null });
        const ending = Object.keys(answers).find((key) => pathname.endsWith(key));
        const answer = ending ? await answers[ending] : [404, {}];
        if (!answer) return req.socket.destroy();
        const text = JSON.stringify(answer[1]);
        const timestamp = String(Math.floor(Date.now() / 1000));
        res.writeHead(answer[0], { 'Content-Type': 'application/json', ...signature(req.method, pathname, timestamp, text) });
        return res.end(text);
    });
});

function signature(method, pathname, timestamp, text) {
    return {
        'X-Patcherly-Timestamp': timestamp,
        'X-Patcherly-Signature': crypto.createHmac('sha256', 'a'.repeat(64))
            .update([method, pathname, timestamp, text].join('\n')).digest('hex'),
    };
}

const bodies = (ending) => requests.filter((r) => r.pathname.endsWith(ending)).map((r) => r.body);

/** Look at the log once: the errors sent. On a busy machine the `expected` ones may take a while. */
async function poll(expected = 0) {
    requests = [];
    agent.consumeNewLogBytes();
    for (let i = 0; i < 100 && bodies('/errors/ingest').length < expected; i++) await sleep(50);
    await sleep(120);
    return bodies('/errors/ingest').map((body) => body.log_line);
}

test.before(async () => {
    await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
    Object.assign(process.env, {
        SERVER_URL: `http://127.0.0.1:${server.address().port}`,
        PATCHERLY_CREDENTIAL_FILE: path.join(ROOT, 'credentials.json'),
        PATCHERLY_IDS_PATH: path.join(ROOT, 'ids.json'),
        PATCHERLY_BACKUP_ROOT: path.join(ROOT, 'backups'),
        PATCHERLY_TARGET_ROOTS: [SITE, ROOT].join(path.delimiter),
        PATCHERLY_QUEUE_PATH: QUEUE,
        LOG_FILE: LOG,
    });
    agent = require('../patcherly_agent.js');
    await new Promise((resolve) => { agent.loadOrDiscoverIds(resolve); });
});

test.after(() => {
    server.closeAllConnections();
    server.close();
    fs.rmSync(ROOT, { recursive: true, force: true });
});

test.beforeEach(() => {
    requests = [];
    answers = { '/errors/ingest': [200, { id: 'e1', status: 'pending' }] };
});

test('reads new lines only, and each once', async () => {
    fs.writeFileSync(LOG, TRACE);
    assert.deepEqual(await poll(), [], 'what was there before the agent is old');
    fs.appendFileSync(LOG, TRACE);
    assert.equal((await poll(1)).length, 1);
    fs.utimesSync(LOG, 9e8, 2e9);
    assert.deepEqual(await poll(), [], 'touching the log is not a new error');
});

test('a line that is still being written waits', async () => {
    fs.appendFileSync(LOG, TRACE.slice(0, -9));
    assert.deepEqual(await poll(), []);
    fs.appendFileSync(LOG, TRACE.slice(-9));
    const [line, ...more] = await poll(1);
    assert.match(line, /reduce[^]*cart\.js:2:22/);
    assert.deepEqual(more, []);
});

test('a new file in place of the log is read from its start', async () => {
    fs.writeFileSync(LOG, `another file, much longer than what was there\n${'x\n'.repeat(400)}${TRACE}`);
    assert.equal((await poll(1)).length, 1);
    fs.writeFileSync(LOG, TRACE); // shorter
    assert.equal((await poll(1)).length, 1);
    fs.unlinkSync(LOG);
    assert.deepEqual(await poll(), []);
    fs.writeFileSync(LOG, TRACE);
    assert.equal((await poll(1)).length, 1, 'a log that appears is new from its first line');
});

test('an emptied log with the very same error again is read', async () => {
    const at = (second) => `2026-12-28 20:00:0${second} ERROR ${TRACE.replace('\n', `\n${'    at step (/app/lib/steps.js:9:1)\n'.repeat(12)}`)}`;
    fs.writeFileSync(LOG, at(1));
    assert.equal((await poll(1)).length, 1);
    fs.writeFileSync(LOG, at(2));
    assert.equal((await poll(1)).length, 1);
});

test('errors queued while the API was down are sent and analyzed, and new ones are kept', async () => {
    answers['/errors/ingest'] = null;
    await agent.processError(TRACE);
    assert.equal(fs.readFileSync(QUEUE, 'utf8').trim().split('\n').length, 1);
    answers['/errors/ingest'] = [200, { id: 'e1', status: 'pending', auto_analyze: true }];
    requests = [];
    await agent.drainQueue();
    await sleep(120);
    assert.equal(bodies('/errors/ingest').length, 1);
    assert.equal(requests.filter((r) => r.pathname.endsWith('/errors/e1/analyze-async')).length, 1);
    assert.ok(!fs.existsSync(QUEUE));
});

test('analysis does not hold the log monitor', async () => {
    let release;
    answers['/errors/ingest'] = [200, { id: 'e1', status: 'pending', auto_analyze: true }];
    answers['/analyze-async'] = new Promise((resolve) => { release = resolve; });
    await agent.processError(TRACE); // must return while the analysis waits
    release([500, {}]);
    await sleep(50);
});

function approvedFix() {
    const file = path.join(SITE, 'cart.js');
    fs.writeFileSync(file, 'a = 1;\nb = 2;\n');
    const fix = `--- a/${file}\n+++ b/${file}\n@@ -1,2 +1,2 @@\n a = 1;\n-b = 2;\n+b = 3;\n`;
    answers['/fix'] = [200, { fix, dry_run: false }];
    answers['/fix/apply-result'] = [200, {}];
    answers['/fix/rollback'] = [200, {}];
    answers['/test/results'] = [200, {}];
    return file;
}
const applied = 'a = 1;\nb = 3;\n';
const original = 'a = 1;\nb = 2;\n';

test('a fix is applied once when two runs meet', async () => {
    const file = approvedFix();
    await Promise.all([agent.processApprovedFixes([{ id: 'e1' }]), agent.processApprovedFixes([{ id: 'e1' }])]);
    assert.equal(fs.readFileSync(file, 'utf8'), applied);
    assert.deepEqual(bodies('/fix/apply-result').map((b) => b.success), [true]);
    const [report] = bodies('/test/results');
    assert.deepEqual([report.passed, report.failed, report.skipped], [0, 0, 1], 'no tests is not a failed test');
});

test('a lost report keeps the backup of the original file', async () => {
    const file = approvedFix();
    answers['/fix/apply-result'] = null;
    await agent.processApprovedFixes([{ id: 'e2' }]);
    assert.equal(fs.readFileSync(file, 'utf8'), applied);
    answers['/fix/apply-result'] = [200, {}];
    requests = [];
    await agent.processApprovedFixes([{ id: 'e2' }]);
    const [report] = bodies('/fix/apply-result');
    assert.equal(report.success, true);
    await agent.processRollingBackErrors([{ id: 'e2', backup_path: report.backup_path }]);
    assert.equal(fs.readFileSync(file, 'utf8'), original);
});

test('a file that is not UTF-8 is left as it is', async () => {
    const file = approvedFix();
    const bytes = Buffer.from('a = 1;\nb = 2;\n// caf\xe9\n', 'latin1');
    fs.writeFileSync(file, bytes);
    await agent.processApprovedFixes([{ id: 'e4' }]);
    assert.equal(bodies('/fix/apply-result')[0].success, false);
    assert.ok(fs.readFileSync(file).equals(bytes));
});

test('the same error can be rolled back again', async () => {
    const file = approvedFix();
    for (const turn of [1, 2]) {
        await agent.processApprovedFixes([{ id: 'e3' }]);
        assert.equal(fs.readFileSync(file, 'utf8'), applied);
        await agent.processRollingBackErrors([{ id: 'e3', backup_path: bodies('/fix/apply-result').at(-1).backup_path }]);
        assert.equal(fs.readFileSync(file, 'utf8'), original);
        assert.deepEqual(bodies('/fix/rollback').map((b) => b.success), Array(turn).fill(true));
    }
});
