/**
 * Offline check of a connector update before anything is downloaded.
 *
 * Each release is signed in CI with an Ed25519 key that never leaves GitHub
 * secrets / offline storage. The signed message binds the connector type, the
 * release version and the archive SHA-256, so neither the CDN (latest.json) nor
 * the API can point a connector at a build the release key did not sign, and an
 * older signed build cannot be replayed (updates must be strictly newer).
 *
 * Same public key and message format in the Python and PHP connectors and in
 * .github/scripts/publish-connectors-r2.sh; keep them in sync.
 */

'use strict';

const crypto = require('crypto');

const RELEASE_PUBLIC_KEY_B64 = 'ZWln6ImYcUqK6J4QoGHXWS5RsfnTTWNG2GTG5Ky+HR0=';
const MESSAGE_PREFIX = 'patcherly-connector-v1';
// DER SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 key.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const SEMVER = /^(\d+)\.(\d+)\.(\d+)$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

function releaseMessage(connectorType, version, sha256) {
    return Buffer.from(`${MESSAGE_PREFIX}\n${connectorType}\n${version}\n${sha256}`, 'utf8');
}

function semver(value) {
    const m = SEMVER.exec(String(value || '').trim().replace(/^v/, ''));
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function isNewer(a, b) {
    for (let i = 0; i < 3; i += 1) {
        if (a[i] !== b[i]) return a[i] > b[i];
    }
    return false;
}

function decodeBase64(value, bytes) {
    const s = String(value || '').trim();
    if (!BASE64.test(s)) return null;
    const buf = Buffer.from(s, 'base64');
    return buf.length === bytes ? buf : null;
}

function ed25519Verify(publicRaw, message, signature) {
    try {
        const key = crypto.createPublicKey({
            key: Buffer.concat([ED25519_SPKI_PREFIX, publicRaw]),
            format: 'der',
            type: 'spki',
        });
        return crypto.verify(null, message, key, signature);
    } catch (_) {
        return false;
    }
}

/**
 * Reason to refuse this update intent, or null when it may be downloaded.
 * @param {Record<string, unknown>} intent
 * @param {{ connectorType: string, artifact: string, currentVersion: string, publicKeyB64?: string }} opts
 * @returns {string|null}
 */
function updateIntentRefusal(intent, opts) {
    const desired = String((intent && intent.desired_version) || '').trim();
    const sha = String((intent && intent.sha256) || '').trim().toLowerCase();
    if (String((intent && intent.artifact) || '').trim() !== opts.artifact) return 'invalid_artifact';
    const want = semver(desired);
    const have = semver(opts.currentVersion);
    if (!want || !have) return 'invalid_version';
    if (!isNewer(want, have)) return 'not_newer';
    const sigB64 = String((intent && intent.signature) || '').trim();
    if (!sigB64) return 'unsigned_release';
    const sig = decodeBase64(sigB64, 64);
    const key = decodeBase64(opts.publicKeyB64 || RELEASE_PUBLIC_KEY_B64, 32);
    if (!sig || !key) return 'bad_signature';
    if (!ed25519Verify(key, releaseMessage(opts.connectorType, desired, sha), sig)) return 'bad_signature';
    return null;
}

module.exports = {
    RELEASE_PUBLIC_KEY_B64,
    releaseMessage,
    ed25519Verify,
    updateIntentRefusal,
};
