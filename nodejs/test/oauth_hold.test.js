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
    console.log('node oauth_hold.test.js: OK');
  } catch (e) {
    console.error(e);
    process.exitCode = 1;
  } finally {
    server.close();
  }
});
