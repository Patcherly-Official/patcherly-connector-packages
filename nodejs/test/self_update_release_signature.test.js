/**
 * Update intents must name our archive, be strictly newer and carry a valid release signature.
 * node --test connectors/nodejs/test/self_update_release_signature.test.js
 */
'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const { ed25519Verify, updateIntentRefusal } = require('../lib/release_signature');
const { applyArchiveUpdate } = require('../lib/self_update');

// RFC 8032 test 1 key; signatures over "patcherly-connector-v1\n<type>\n2.14.0\n" + "ab"*32.
const TEST_KEY = '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=';
const SIG = 'FibbpSEYEbHzHo7aJ7kuSAxuIAOmh6SfsxDbTzXJvIgU5mdD3xOy7u8wzKj5cgw8D84QI/Uc2Sc98xIMooz9Ag==';
const PY_SIG = 'pdgakSuGKTSz7Ic4hyjN+CuYTu86f1xdncai0hGbisqJd/9lNq5eOsGPgV3VKjucV7BftJ5V4Tg3L6EnPJiMAg==';

function intent(over = {}) {
  return {
    desired_version: '2.14.0',
    sha256: 'ab'.repeat(32),
    artifact: 'nodejs-connector.tar.gz',
    reason: 'auto',
    signature: SIG,
    ...over,
  };
}

function refusal(i, currentVersion = '2.13.15') {
  return updateIntentRefusal(i, {
    connectorType: 'nodejs',
    artifact: 'nodejs-connector.tar.gz',
    currentVersion,
    publicKeyB64: TEST_KEY,
  });
}

test('RFC 8032 vector', () => {
  const pk = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
  const sig = Buffer.from(
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
    'hex'
  );
  assert.equal(ed25519Verify(pk, Buffer.alloc(0), sig), true);
  assert.equal(ed25519Verify(pk, Buffer.from('x'), sig), false);
});

test('signed newer release is accepted', () => {
  assert.equal(refusal(intent()), null);
});

test('downgrade and same version are refused', () => {
  assert.equal(refusal(intent(), '2.14.0'), 'not_newer');
  assert.equal(refusal(intent(), '2.15.1'), 'not_newer');
});

test('unsigned or tampered releases are refused', () => {
  assert.equal(refusal(intent({ signature: '' })), 'unsigned_release');
  assert.equal(refusal(intent({ sha256: 'cd'.repeat(32) })), 'bad_signature');
  assert.equal(refusal(intent({ desired_version: '2.14.1' })), 'bad_signature');
  assert.equal(refusal(intent({ signature: PY_SIG })), 'bad_signature');
  assert.equal(refusal(intent({ signature: 'not base64!' })), 'bad_signature');
});

test('wrong artifact or version is refused', () => {
  assert.equal(refusal(intent({ artifact: 'python-connector.tar.gz' })), 'invalid_artifact');
  assert.equal(refusal(intent({ artifact: '../nodejs-connector.tar.gz' })), 'invalid_artifact');
  assert.equal(refusal(intent({ desired_version: 'latest' })), 'invalid_version');
});

test('apply refuses before any download', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'patcherly-upd-'));
  try {
    fs.writeFileSync(path.join(root, '.patcherly_install_layout'), 'archive\n');
    let r = await applyArchiveUpdate(intent(), { currentVersion: '2.14.0', installRoot: root });
    assert.deepEqual(r, { ok: false, reason: 'not_newer', version: null });
    // Production key: the test signature does not verify, nothing is fetched.
    r = await applyArchiveUpdate(intent(), { currentVersion: '2.13.15', installRoot: root });
    assert.equal(r.reason, 'bad_signature');
    assert.equal(fs.existsSync(path.join(root, '.patcherly_update_last_attempt')), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
