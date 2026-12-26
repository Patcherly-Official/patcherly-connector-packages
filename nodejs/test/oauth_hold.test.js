'use strict';
// A refused refresh token is not sent again for an hour; a new pairing is used at once.
const assert = require('assert');
const http = require('http');
const { ensureFreshToken } = require('../oauth_client');

let tokenCalls = 0;
const server = http.createServer((req, res) => {
  if (req.url === '/v1/oauth/token') tokenCalls += 1;
  res.writeHead(400, { 'Content-Type': 'application/json' });
  res.end('{"error":"invalid_grant","error_description":"site_disabled"}');
});

server.listen(0, '127.0.0.1', async () => {
  const apiBase = `http://127.0.0.1:${server.address().port}`;
  let refresh = 'old';
  const store = {
    load: () => ({ access_token: 'a', refresh_token: refresh }),
    isExpired: () => true,
  };
  const call = () => ensureFreshToken({ apiBase, clientId: 'c', store });
  try {
    await assert.rejects(call);
    await assert.rejects(call, (e) => e.onHold === true);
    assert.strictEqual(tokenCalls, 1);
    refresh = 'new';
    await assert.rejects(call);
    assert.strictEqual(tokenCalls, 2);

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
