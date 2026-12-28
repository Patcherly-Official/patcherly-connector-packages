'use strict';
// The API says stop: no more calls, also after a restart, until the site is paired again.
const assert = require('assert');
const http = require('http');
const { ensureFreshToken } = require('../oauth_client');

const SITE_DISABLED = { error: 'invalid_grant', error_description: 'site_disabled' };
let refusal = { ...SITE_DISABLED, resume: 'enable' };
let tokenCalls = 0;
let revokeCalls = 0;
const server = http.createServer((req, res) => {
  if (req.url === '/v1/oauth/token') tokenCalls += 1;
  res.writeHead(400, { 'Content-Type': 'application/json' });
  if (req.url === '/v1/oauth/revoke') revokeCalls += 1;
  res.end(JSON.stringify(refusal));
});

server.listen(0, '127.0.0.1', async () => {
  const apiBase = `http://127.0.0.1:${server.address().port}`;
  let file = { access_token: 'a', refresh_token: 'old' };
  const store = {
    load: () => file,
    save: (creds) => { file = creds; },
    isExpired: () => true,
  };
  const call = () => ensureFreshToken({ apiBase, clientId: 'c', store });
  try {
    await assert.rejects(call);
    await assert.rejects(call, (e) => e.onHold === true);
    assert.strictEqual(tokenCalls, 1);
    assert.strictEqual(revokeCalls, 0, 'the API already knows');
    assert.ok(!file.pairing_ended, 'a disabled site is checked again after a restart');
    file = { access_token: 'a', refresh_token: 'new' };
    await Promise.all([assert.rejects(call), assert.rejects(call)]);
    assert.strictEqual(tokenCalls, 2, 'two timers at once share one refresh: a refresh token works once');

    // Disconnected: saved with the tokens, so another process does not call either.
    refusal = { ...SITE_DISABLED, resume: 'pairing' };
    file = { access_token: 'a', refresh_token: 'gone' };
    await assert.rejects(call);
    assert.strictEqual(file.pairing_ended, true);
    delete require.cache[require.resolve('../oauth_client')];
    const restarted = require('../oauth_client');
    await assert.rejects(restarted.ensureFreshToken({ apiBase, clientId: 'c', store: { ...store, isExpired: () => false } }), (e) => e.onHold === true);
    assert.strictEqual(tokenCalls, 3);
    assert.strictEqual(revokeCalls, 0);

    // An answer about an older token does not stop a new pairing.
    file = { access_token: 'a', refresh_token: 'paired-again' };
    restarted.stopCalls(store, 'gone', 'pairing');
    assert.ok(!file.pairing_ended);

    // Refused for another reason: the API still hears about it.
    refusal = { error: 'invalid_grant', resume: 'pairing' };
    await assert.rejects(call);
    assert.deepStrictEqual([file.pairing_ended, revokeCalls], [true, 1]);

    // The API does not answer: as many tries as came with the saved token, at most 5, else 3.
    const tries = async (sent) => {
      let calls = 0;
      const down = http.createServer((req, res) => {
        if (req.url === '/v1/oauth/token') calls += 1;
        res.writeHead(503);
        res.end('{}');
      });
      await new Promise((r) => down.listen(0, '127.0.0.1', r));
      const realTimeout = global.setTimeout;
      global.setTimeout = (fn, ms, ...a) => realTimeout(fn, ms > 3000 ? ms : 0, ...a);
      await assert.rejects(ensureFreshToken({
        apiBase: `http://127.0.0.1:${down.address().port}`,
        clientId: 'c',
        store: { load: () => ({ refresh_token: `r${sent}`, local_refresh_retries: sent }), isExpired: () => true },
      }));
      global.setTimeout = realTimeout;
      down.close();
      return calls;
    };
    assert.deepStrictEqual([await tries(1), await tries(4), await tries(50), await tries(undefined)], [1, 4, 5, 3]);
    console.log('node oauth_hold.test.js: OK');
  } catch (e) {
    console.error(e);
    process.exitCode = 1;
  } finally {
    server.close();
  }
});
