/*
 * Node.js Agent for real-time log monitoring and fix application.
 * Monitors a log file, detects errors, sends error context to the central server,
 * applies fixes with rollback capabilities, and supports secure communication (HMAC).
 *
 * Implementation Summary:
 * - monitorLogs: Monitors a log file for new error entries using fs.watch.
 * - processError: Sends error context to the central server using fetch API.
 * - applyFix: Parses the unified-diff patch, runs canApply preflight, creates a
 *   backup only when about to write, then applies. Context drift reports
 *   reason=source_stale (no backup). On write failure, triggers rollback.
 * - rollbackFromBackup: Restores file state from the pre-write backup taken inside applyFix.
 *
 * Uses AgentBackupManager and PatchApplicator. Pair first with `patcherly login`
 * (this file does not accept login/logout argv; use patcherly_cli.js).
 */

const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { execFile } = require('child_process');
const util = require('util');
const execFileAsync = util.promisify(execFile);
const { buildIngestSeverityFields, shouldSkipLogLineForIngest } = require('./lib/ingest_severity.js');
const { enrichIngestPayloadWithFileContext } = require('./lib/fileContextReader.js');
const { detectNodeFramework } = require('./framework_detect');
const apiPaths = require('./lib/api_paths.js');
const {
    FIX_APPROVE_STATUSES,
    ALREADY_APPROVED_APPLY_STATUSES,
    APPROVE_409_SOFT_STOP_CODES,
    httpErrorCode,
    httpErrorDetail,
} = require('./lib/http_error_detail.js');
const { namedPaths, appPath } = apiPaths;

// Shell metacharacters rejected by post-apply manifest steps. Mirrors the
// denylist in connectors/python/patcherly_agent.py:_run_post_apply_steps and
// connectors/php/patcherly_agent.php:tokenizeCommand. Keep these three lists in
// lock-step - `tests/unit/test_connector_alignment.py::test_post_apply_shell_token_denylist_parity`
// pins the contract.
const POST_APPLY_DENYLIST_TOKENS = ['&&', '||', '|', ';', '`', '$(', '>', '<'];
const POST_APPLY_ALLOWED_BINARIES_FLOOR = [
    'php', 'php.exe', 'node', 'node.exe', 'npm', 'npm.cmd', 'npx', 'npx.cmd',
    'yarn', 'yarn.cmd', 'python', 'python3', 'python.exe', 'py', 'py.exe',
    'pip', 'pip3', 'pytest', 'composer', 'phpunit', 'pest', 'make', 'cargo', 'go',
    'pm2', 'systemctl', 'supervisorctl',
];

function resolvePostApplyAllowedBinaries(fromApi) {
    if (Array.isArray(fromApi) && fromApi.length > 0) {
        const cleaned = fromApi.map((x) => String(x).trim().toLowerCase()).filter(Boolean);
        if (cleaned.length) return new Set(cleaned);
    }
    return new Set(POST_APPLY_ALLOWED_BINARIES_FLOOR);
}

/** Exact allowlist match, plus versioned interpreters (php8.3, python3.12). */
function isPostApplyBinaryAllowed(binBase, allowedBins) {
    if (allowedBins.has(binBase)) return true;
    let m = /^(php)(\d+(?:\.\d+)*)(\.exe)?$/.exec(binBase);
    if (m) {
        const plain = m[1] + (m[3] || '');
        return allowedBins.has(plain) || allowedBins.has(m[1]);
    }
    m = /^(python)(\d+(?:\.\d+)*)(\.exe)?$/.exec(binBase);
    if (m) {
        const plain = m[1] + (m[3] || '');
        return allowedBins.has(plain) || allowedBins.has(m[1]) || allowedBins.has('python3');
    }
    return false;
}

/**
 * Tokenise a shell-style command string into an argv array WITHOUT going
 * through /bin/sh. Supports single quotes (no escapes inside), double quotes
 * (with backslash escapes), and word splitting on unquoted whitespace.
 *
 * Returns null on unbalanced quotes - callers must treat that as
 * "reject this step", same as the Python connector's `shlex.split` raising.
 */
function tokenizePostApplyCommand(input) {
    const s = String(input || '');
    const argv = [];
    let cur = '';
    let inSingle = false;
    let inDouble = false;
    let hasToken = false;
    for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (inSingle) {
            if (ch === "'") {
                inSingle = false;
            } else {
                cur += ch;
            }
            continue;
        }
        if (inDouble) {
            if (ch === '\\' && i + 1 < s.length) {
                const next = s[i + 1];
                if (next === '"' || next === '\\' || next === '$' || next === '`') {
                    cur += next;
                    i += 1;
                } else {
                    cur += ch;
                }
            } else if (ch === '"') {
                inDouble = false;
            } else {
                cur += ch;
            }
            continue;
        }
        if (ch === "'") { inSingle = true; hasToken = true; continue; }
        if (ch === '"') { inDouble = true; hasToken = true; continue; }
        if (ch === ' ' || ch === '\t') {
            if (hasToken) { argv.push(cur); cur = ''; hasToken = false; }
            continue;
        }
        cur += ch;
        hasToken = true;
    }
    if (inSingle || inDouble) return null;
    if (hasToken) argv.push(cur);
    return argv;
}
const { AgentBackupManager } = require('./backup_manager');
const { PatchApplicator, PatchParseError, PatchApplyError, isSourceStaleCanApplyError } = require('./patch_applicator');
const { QueueManager, classifyIngestStatus } = require('./queue_manager');
const { sanitizeLogLineForIngest } = require('./sanitizer');

// v1.47 log-path policy (connector-side defence in depth - mirrors a strict
// subset of server/app/core/log_path_policy.py). A compromised dashboard
// tenant must not be able to make the connector fopen() arbitrary files.
const ALLOWED_LOG_PATH_ROOTS = [
    '/var/log/', '/srv/', '/opt/', '/home/', '/tmp/', '/app/',
    'logs/', 'log/', 'storage/logs/', 'app/logs/',
];

function isSiteRootBasename(stripped) {
    // Mirrors the server-side SITE_ROOT_TOKEN ('./') sentinel in
    // server/app/core/log_path_policy.py: a single basename with optional
    // leading '/' is treated as relative to the connector's working directory
    // (shared-hosting / WP Engine SFTP-jail UX). Internal slashes still rejected.
    const norm = stripped.replace(/\\/g, '/').replace(/^\/+/, '');
    return norm.length > 0 && !norm.includes('/');
}

function validateLogPath(p) {
    if (typeof p !== 'string') throw new Error('path is not a string');
    const stripped = p.trim();
    if (!stripped) throw new Error('empty path');
    if (stripped.includes('\u0000')) throw new Error('NUL byte in path');
    const segs = stripped.replace(/\\/g, '/').split('/');
    if (segs.includes('..')) throw new Error("traversal segment ('..')");
    const base = path.basename(stripped);
    if (base.startsWith('.')) throw new Error('dot-prefixed basename is not allowed');

    // Site-root single-basename short-circuit. Strip leading '/' and resolve
    // under CWD; if the candidate stays inside CWD it cannot escape (no
    // internal separators were allowed in the first place).
    if (isSiteRootBasename(stripped)) {
        try {
            const cwdReal = fs.realpathSync.native(process.cwd());
            const candidate = path.resolve(cwdReal, stripped.replace(/\\/g, '/').replace(/^\/+/, ''));
            const candidateReal = fs.existsSync(candidate) ? fs.realpathSync.native(candidate) : candidate;
            const candidateNorm = candidateReal.replace(/\\/g, '/');
            const cwdNorm = cwdReal.replace(/\\/g, '/').replace(/\/+$/, '');
            if (candidateNorm === cwdNorm || candidateNorm.startsWith(cwdNorm + '/')) {
                return;
            }
        } catch (e) {
            // Fall through to the standard allow-list check below.
        }
    }

    let resolved;
    try {
        resolved = fs.existsSync(stripped) ? fs.realpathSync.native(stripped) : path.resolve(stripped);
    } catch (e) {
        throw new Error(`cannot resolve path: ${e.message}`);
    }
    const norm = resolved.replace(/\\/g, '/');
    const ok = ALLOWED_LOG_PATH_ROOTS.some((r) => norm.startsWith(r) || norm.replace(/^\/+/, '').startsWith(r.replace(/^\/+/, '')));
    if (!ok) throw new Error(`resolved path '${resolved}' is outside the allow-list`);
}
// Phase-4 (v1.46): OAuth-only auth provider - requires `patcherly login` before starting.
const authProvider = require('./auth_provider');
const { CredentialStore } = require('./credential_store');

// Try to load .env file if dotenv is available
try {
    require('dotenv').config();
} catch (e) {
    // dotenv not available, try manual .env parsing
    function loadEnvManual() {
        const envFiles = [
            path.join(__dirname, '.env'),
            path.join(__dirname, '..', '.env'),
            path.join(process.cwd(), '.env')
        ];
        for (const envFile of envFiles) {
            if (fs.existsSync(envFile)) {
                try {
                    const content = fs.readFileSync(envFile, 'utf8');
                    for (const line of content.split('\n')) {
                        const trimmed = line.trim();
                        if (trimmed && !trimmed.startsWith('#') && trimmed.includes('=')) {
                            const [key, ...valueParts] = trimmed.split('=');
                            const value = valueParts.join('=').trim().replace(/^["']|["']$/g, '');
                            if (key && !process.env[key.trim()]) {
                                process.env[key.trim()] = value;
                            }
                        }
                    }
                    break;
                } catch (err) {
                    // Ignore parse errors
                }
            }
        }
    }
    loadEnvManual();
}

// Configuration - mutable so server-provided log paths can override
let LOG_FILE = process.env.LOG_FILE || path.join(__dirname, 'sample.log');
const {
  extractErrorEvents: extractErrorEventsPartitioned,
  IncompleteLogCarry,
} = require('./lib/error_event_extract');
const logEventCarry = new IncompleteLogCarry();
const { DEFAULT_API_URL, getConfiguredServerUrl, isExplicitApiBaseConfigured } = require('./api_base');
/**
 * Bumped automatically by setup/git-hooks/bump_version_from_branch.py (pre-commit) and the
 * update-release-latest.yml workflow so the value baked into every released tarball matches
 * the connector release version. Reported to the API on every context upload.
 */
const PATCHERLY_CONNECTOR_VERSION = '2.15.6';
// So auth_provider User-Agent matches the agent version anchor (not only package.json).
if (!process.env.PATCHERLY_CONNECTOR_VERSION) {
    process.env.PATCHERLY_CONNECTOR_VERSION = PATCHERLY_CONNECTOR_VERSION;
}
let CENTRAL_SERVER_URL = getConfiguredServerUrl();
const IDS_PATH = process.env.PATCHERLY_IDS_PATH || path.join(__dirname, 'patcherly_ids.json');
const QUEUE_PATH = process.env.PATCHERLY_QUEUE_PATH || path.join(__dirname, 'patcherly_queue.jsonl');
let TENANT_ID = null;
let TARGET_ID = null;
/**
 * Error IDs are short opaque tokens (uuid / hex / safe slugs). Reject anything
 * that could affect URL structure or smuggle path segments before substituting
 * into the upstream /v1/errors/{id}/(approve|reject-patch) URL. Defence-in-depth
 * for the same class of risk Semgrep raised against the Python connector --
 * even though encodeURIComponent already escapes URL components and the
 * Patcherly server validates the id again, we keep the eid scope tight here
 * so a future change cannot accidentally widen the blast radius.
 */
const APPROVAL_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
/** Serialize apply + post-apply + apply-result for one workflow (bounded wait; throws LOCK_TIMEOUT if still busy). */
const LOCK_POLL_MS = 50;
const LOCK_MAX_WAIT_MS = parseInt(process.env.PATCHERLY_WORKFLOW_LOCK_WAIT_MS || '120000', 10);
let applyRestartBusy = false;
/** At most one successful post-apply per error_id per process */
const postApplySuccessErrorIds = new Set();

async function withApplyRestartLock(fn) {
    const start = Date.now();
    while (applyRestartBusy) {
        if (Date.now() - start > LOCK_MAX_WAIT_MS) {
            throw new Error('LOCK_TIMEOUT');
        }
        await new Promise((r) => setTimeout(r, LOCK_POLL_MS));
    }
    applyRestartBusy = true;
    try {
        return await fn();
    } finally {
        applyRestartBusy = false;
    }
}

/**
 * Log non-OK responses from POST /v1/errors/{id}/fix/apply-result.
 *
 * 409 is treated as terminal: the server is canonical and has already advanced
 * this error (race with another connector callback or operator action). We do
 * NOT retry - we log the conflict with the server-returned status and continue
 * with the next pending error. All other non-OK responses keep the existing
 * "warn-and-continue" behaviour (retries, if any, happen at the outer loop).
 */
async function reportApplyResultResponse(label, errorId, response) {
    if (response.ok) return;
    if (response.status === 409) {
        let detail = '';
        try {
            const body = await response.clone().json();
            detail = body && body.detail ? String(body.detail) : '';
        } catch (_) {
            // ignore parse errors
        }
        console.warn(
            `apply-result${label ? ` (${label})` : ''} returned 409 for ${errorId}; ` +
                `server is canonical, not retrying. detail=${detail}`,
        );
        return;
    }
    console.warn(`apply-result${label ? ` (${label})` : ''} failed:`, response.status);
}

/** Post apply-result when lock was not acquired (another workflow still running). */
async function postApplyResultRestartInProgress(errorId) {
    const applyPayload = {
        success: false,
        fix_path: LOG_FILE,
        message: 'workflow_lock_wait_timeout',
        post_apply: {
            ran: false,
            skipped_reason: 'restart_in_progress',
            message: 'another_workflow_holds_lock',
        },
    };
    const path4 = appPath('errors', String(errorId), 'fix', 'apply-result');
    const body = JSON.stringify(applyPayload);
    const signedHeaders4 = await signRequest('POST', path4, body, { 'Content-Type': 'application/json' });
    const endpoint4 = buildApiEndpoint(path4);
    const r4 = await fetch(endpoint4, { method: 'POST', headers: signedHeaders4, body });
    await reportApplyResultResponse('restart_in_progress', errorId, r4);
}

const PROTECTION_MODE_SENTINEL = path.join(__dirname, '.protection_mode_until');
const SUSPICIOUS_REFUSAL_MSG =
    'Connector refused to apply: server marked this patch as suspicious';

function clearExpiredProtectionMode() {
    if (!fs.existsSync(PROTECTION_MODE_SENTINEL)) return;
    let raw;
    try {
        raw = fs.readFileSync(PROTECTION_MODE_SENTINEL, 'utf8').trim();
    } catch (err) {
        console.error('Failed to read protection mode sentinel:', err);
        return;
    }
    if (!raw || raw.toLowerCase() === 'indefinite') return;
    const expiry = Date.parse(raw);
    if (Number.isNaN(expiry)) {
        console.error(`Invalid protection mode until in sentinel: ${raw}`);
        return;
    }
    if (Date.now() >= expiry) {
        try {
            fs.unlinkSync(PROTECTION_MODE_SENTINEL);
        } catch (err) {
            console.error('Failed to remove expired protection mode sentinel:', err);
        }
    }
}

function isProtectionModeStandby() {
    clearExpiredProtectionMode();
    if (!fs.existsSync(PROTECTION_MODE_SENTINEL)) return false;
    let raw;
    try {
        raw = fs.readFileSync(PROTECTION_MODE_SENTINEL, 'utf8').trim();
    } catch (err) {
        console.error('Failed to read protection mode sentinel:', err);
        return true;
    }
    if (!raw || raw.toLowerCase() === 'indefinite') return true;
    const expiry = Date.parse(raw);
    if (Number.isNaN(expiry)) {
        console.error(`Invalid protection mode until in sentinel: ${raw}`);
        return true;
    }
    return Date.now() < expiry;
}

function enterProtectionModeStandby(until) {
    const value = until ? String(until).trim() : 'indefinite';
    try {
        fs.writeFileSync(PROTECTION_MODE_SENTINEL, `${value}\n`, 'utf8');
    } catch (err) {
        console.error('Failed to write protection mode sentinel:', err);
    }
}

function handleProtectionModeHttp(statusCode, bodyText) {
    if (Number(statusCode) !== 423) return false;
    let matched = false;
    let until = null;
    try {
        const data = JSON.parse(bodyText || '{}');
        const detail = data && data.detail;
        if (detail && detail.code === 'target_protection_mode_active') {
            until = detail.until;
            matched = true;
        }
    } catch (err) {
        console.error('Failed to parse protection-mode 423 body:', err);
        return false;
    }
    if (!matched) return false;
    enterProtectionModeStandby(until);
    console.warn(
        `Site silence standby (protection mode or Pause) until ${until || 'manual release'}; ` +
            'pausing ingest and fix polling.',
    );
    return true;
}

async function postRefusedApplyResult(errorId, message, label = '') {
    const applyPayload = {
        success: false,
        fix_path: LOG_FILE,
        message,
    };
    try {
        const path4 = appPath('errors', String(errorId), 'fix', 'apply-result');
        const body = JSON.stringify(applyPayload);
        const signedHeaders4 = await signRequest('POST', path4, body, { 'Content-Type': 'application/json' });
        const endpoint4 = buildApiEndpoint(path4);
        const r4 = await fetch(endpoint4, { method: 'POST', headers: signedHeaders4, body });
        await reportApplyResultResponse(label || 'refused', errorId, r4);
    } catch (err) {
        console.error(`apply-result (${label || 'refused'}) failed:`, err);
    }
}

// Cache for exclude_paths (default 5 min; ~60s while soft_hold/server_retrying)
let EXCLUDE_PATHS = [];
let EXCLUDE_PATHS_CACHE_TIME = 0;
const EXCLUDE_PATHS_CACHE_TTL_DEFAULT_MS = 300000;
const EXCLUDE_PATHS_CACHE_TTL_RECONNECT_MS = 60000;
let EXCLUDE_PATHS_CACHE_TTL_MS = EXCLUDE_PATHS_CACHE_TTL_DEFAULT_MS;
let LAST_RECONNECT_NUDGE_AT = null;
let contextLastUpload = 0;
const CONTEXT_UPLOAD_TTL = 300000; // 5 minutes

/** Detect code_language for ingest (AI template selection). Default javascript; typescript if package.json has type: module + ts deps. */
function detectLanguageForIngest() {
    try {
        const pkgPath = path.join(process.cwd(), 'package.json');
        if (fs.existsSync(pkgPath)) {
            const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
            const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
            if (deps.typescript || deps.ts-node) return 'typescript';
        }
    } catch (e) { /* ignore */ }
    return 'javascript';
}

/** Detect code_framework for ingest (runtime, then filesystem cues). */
function detectFrameworkForIngest(hintPath) {
    try {
        return detectNodeFramework(hintPath || null);
    } catch (_) {
        return null;
    }
}

// Build a direct-API endpoint URL from a registry path (/v1/..., /auth/...).
function buildApiEndpoint(path) {
    if (typeof path === 'string' && /^https?:\/\//i.test(path)) {
        return path;
    }
    const normalized = path.startsWith('/') ? path : `/${path}`;
    return `${CENTRAL_SERVER_URL.replace(/\/$/, '')}${normalized}`;
}

/** Registry connector-status path with version + layout query (HMAC + URL parity). */
function connectorStatusPathWithVersion() {
    const base = namedPaths.named_paths_targets_connector_status;
    const params = [];
    const ver = (PATCHERLY_CONNECTOR_VERSION || '').trim();
    if (ver) {
        params.push(`plugin_version=${encodeURIComponent(ver)}`);
    }
    try {
        const selfUpdate = require('./lib/self_update.js');
        const layout = selfUpdate.detectInstallLayout();
        if (layout) {
            params.push(`install_layout=${encodeURIComponent(layout)}`);
        }
        if (selfUpdate.preferAutoUpdateEnv()) {
            params.push('prefer_auto_update=1');
        }
    } catch (_) {
        // Optional module — status still works without layout hints
    }
    if (!params.length) return base;
    const sep = base.includes('?') ? '&' : '?';
    return `${base}${sep}${params.join('&')}`;
}

// Initialize backup manager, patch applicator, and queue manager
const BACKUP_ROOT = process.env.PATCHERLY_BACKUP_ROOT || '.patcherly_backups';
const backupManager = new AgentBackupManager(BACKUP_ROOT);
const patchApplicator = new PatchApplicator();
const queueManager = new QueueManager(QUEUE_PATH);

async function loadOrDiscoverIds(cb){
    try {
        if (fs.existsSync(IDS_PATH)){
            const d = JSON.parse(fs.readFileSync(IDS_PATH, 'utf8'));
            TENANT_ID = d.tenant_id || null;
            TARGET_ID = d.target_id || null;
            EXCLUDE_PATHS = d.exclude_paths || [];
            // Force connector-status refresh after process start so log_readiness_pending runs.
            EXCLUDE_PATHS_CACHE_TIME = 0;
            if (TENANT_ID && TARGET_ID) return cb && cb();
        }
    } catch(e) { console.warn('Failed reading ids file', e); }

    // Fallback: read target_id/tenant_id from the OAuth credential bundle (bound at login time).
    try {
        const store = new CredentialStore();
        const creds = store.load();
        if (creds && creds.target_id && creds.tenant_id) {
            TENANT_ID = String(creds.tenant_id);
            TARGET_ID = String(creds.target_id);
            try {
                fs.writeFileSync(IDS_PATH, JSON.stringify({
                    tenant_id: TENANT_ID,
                    target_id: TARGET_ID,
                    exclude_paths: EXCLUDE_PATHS,
                    exclude_paths_cache_time: EXCLUDE_PATHS_CACHE_TIME,
                }, null, 2));
            } catch (_) {}
            return cb && cb();
        }
    } catch (e) { console.warn('Failed reading credentials for id discovery:', e.message || e); }

    // Last resort: ask the API (requires valid OAuth credentials from `patcherly login`).
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);
    try {
        const statusPath = connectorStatusPathWithVersion();
        const signedHeaders = await signRequest('GET', statusPath, '');
        const endpoint = buildApiEndpoint(statusPath);
        fetch(endpoint, { headers: signedHeaders, signal: controller.signal })
            .then(async r => {
                clearTimeout(timeoutId);
                if (!r.ok) {
                    if (r.status === 401 || r.status === 403) {
                        console.warn('OAuth authentication failed. Run `patcherly login` to re-authenticate.');
                    } else if (r.status >= 500) {
                        console.warn('API server error:', r.status, ' - will retry on next discovery attempt.');
                    } else {
                        console.warn('API request failed:', r.status);
                    }
                    return null;
                }
                return r.json();
            })
            .then(j => {
                if (j && j.tenant_id != null && j.target_id != null) {
                    TENANT_ID = String(j.tenant_id); TARGET_ID = String(j.target_id);
                    if (j.exclude_paths) {
                        EXCLUDE_PATHS = j.exclude_paths;
                        EXCLUDE_PATHS_CACHE_TIME = Date.now();
                    }
                    try {
                        fs.writeFileSync(IDS_PATH, JSON.stringify({
                            tenant_id: TENANT_ID,
                            target_id: TARGET_ID,
                            exclude_paths: EXCLUDE_PATHS,
                            exclude_paths_cache_time: EXCLUDE_PATHS_CACHE_TIME,
                        }, null, 2));
                    } catch (_) {}
                }
            })
            .catch(err => {
                clearTimeout(timeoutId);
                if (err.name === 'AbortError' || err.name === 'TimeoutError') {
                    console.warn('API request timeout');
                } else if (err.code === 'ECONNREFUSED' || err.code === 'ENOTFOUND' || err.code === 'ETIMEDOUT') {
                    console.warn('API connection failed:', err.message || err.code || err);
                } else {
                    console.warn('Failed to discover tenant/target ids:', err.message || err);
                }
                console.log('Will retry on next discovery attempt. Agent will continue monitoring logs.');
            })
            .finally(() => cb && cb());
    } catch (e) {
        clearTimeout(timeoutId);
        console.log('Run `patcherly login` first to authenticate the connector.');
        return cb && cb();
    }
}

// All server-provided log paths (custom first, then preset). LOG_FILE is the primary path.
let SERVER_LOG_PATHS = [];
/** @type {Record<string, number>} */
const LOG_OFFSETS = Object.create(null);
/** @type {Record<string, number>} */
const LOG_MTIMES = Object.create(null);

/**
 * Prefer DEMO_LOG_PATH / first existing readable path over missing presets.
 * Mirrors PHP ``pickPrimaryLogPath`` and Python ``_pick_primary_log_path``.
 */
function pickPrimaryLogPath(paths) {
    const demo = process.env.DEMO_LOG_PATH || '';
    if (demo) {
        try {
            fs.accessSync(demo, fs.constants.R_OK);
            return demo;
        } catch (_) { /* fall through */ }
    }
    for (const p of paths) {
        if (!p) continue;
        try {
            fs.accessSync(p, fs.constants.R_OK);
            return p;
        } catch (_) { /* try next */ }
    }
    return paths[0];
}

/**
 * Fetch enabled log paths from GET /api/targets/{target_id}/log-paths/connector.
 * Stores ALL returned paths in SERVER_LOG_PATHS; sets LOG_FILE to DEMO_LOG_PATH
 * or the first existing readable path (not blindly paths[0] - Apache presets
 * would otherwise win on local Docker demos that write /app/logs/error.log).
 */
async function fetchLogPathsFromServer(cb) {
    if (!TARGET_ID) {
        return cb && cb();
    }
    try {
        const urlPath = appPath('targets', String(TARGET_ID), 'log-paths', 'connector');
        const signedHeaders = await signRequest('GET', urlPath, '');
        const endpoint = buildApiEndpoint(urlPath);
        fetch(endpoint, { headers: signedHeaders })
            .then(r => r.ok ? r.json() : null)
            .then(j => {
                const paths = j && Array.isArray(j.log_paths) ? j.log_paths.filter(Boolean) : null;
                if (paths && paths.length > 0) {
                    // Resolve relative presets under cwd (demo entrypoint cds to /app).
                    // Drop paths outside the allow-list (defence in depth vs dashboard).
                    const resolved = [];
                    for (const p of paths) {
                        if (!p) continue;
                        const abs = path.isAbsolute(p) ? p : path.resolve(process.cwd(), p);
                        try {
                            validateLogPath(abs);
                            resolved.push(abs);
                        } catch (e) {
                            console.warn(`Dropping unsafe server log path "${p}": ${e.message}`);
                        }
                    }
                    const demo = process.env.DEMO_LOG_PATH || '';
                    SERVER_LOG_PATHS = resolved.length
                        ? resolved
                        : (demo ? [demo] : []);
                    LOG_FILE = pickPrimaryLogPath(
                        SERVER_LOG_PATHS.length ? SERVER_LOG_PATHS : [demo || LOG_FILE].filter(Boolean)
                    );
                    console.log('Using server-provided log paths:', SERVER_LOG_PATHS.slice(0, 5).join(', '));
                    console.log('Primary monitor:', LOG_FILE);
                }
            })
            .catch(() => {})
            .finally(() => cb && cb());
    } catch (e) {
        return cb && cb();
    }
}

/**
 * Build list of candidate log paths (server-provided only) and POST to API for dashboard display.
 * Reports ALL server-provided paths - no hardcoded fallback lists.
 */
async function reportDiscoveredLogPaths(cb) {
    if (!TARGET_ID) {
        return cb && cb();
    }
    const candidates = [];
    const seen = new Set();
    function add(p, tier) {
        if (!p || seen.has(p)) return;
        seen.add(p);
        const ex = fs.existsSync(p);
        const rd = ex && (() => { try { fs.accessSync(p, fs.constants.R_OK); return true; } catch (_) { return false; } })();
        candidates.push({ path: p, exists: ex, readable: rd, source_tier: tier });
    }
    // Report all server-provided paths (presets + custom, already fetched from API)
    const pathsToReport = SERVER_LOG_PATHS.length > 0 ? SERVER_LOG_PATHS : [LOG_FILE];
    pathsToReport.forEach(p => add(p, 'server'));
    if (candidates.length === 0) return cb && cb();
    const body = JSON.stringify({ paths: candidates.slice(0, 200) });
    const urlPath = appPath('targets', String(TARGET_ID), 'log-paths', 'discovered');
    try {
        const signedHeaders = await signRequest('POST', urlPath, body, { 'Content-Type': 'application/json' });
        const endpoint = buildApiEndpoint(urlPath);
        fetch(endpoint, { method: 'POST', headers: signedHeaders, body })
            .then(() => {})
            .catch(() => {})
            .finally(() => cb && cb());
    } catch (e) {
        return cb && cb();
    }
}

/**
 * Collect Node environment context and POST to /api/context/upload (throttled).
 * Consent tier (full/minimal/off) is read from PATCHERLY_CONTEXT_CONSENT env or
 * {PATCHERLY_CACHE_DIR}/context_consent file, defaulting to full.
 */
async function collectAndUploadContext({ force = false } = {}) {
    const now = Date.now();
    if (!force && now - contextLastUpload < CONTEXT_UPLOAD_TTL) return;
    try {
        const { getContextConsent } = require('./context_consent');
        const NodeJSContextCollector = require('./context_collector');

        const { tier } = getContextConsent();
        if (tier === 'off') {
            console.log('[patcherly] Context upload skipped (consent=off)');
            contextLastUpload = now;
            return;
        }

        const collector = new NodeJSContextCollector();
        const contextData = tier === 'full' ? collector.collectAll() : collector.collectMinimal();
        contextData.context_mode = tier;
        contextData.patcherly_connector_version = PATCHERLY_CONNECTOR_VERSION;

        const server = contextData.server && typeof contextData.server === 'object' ? contextData.server : {};
        const payload = {
            context_type: 'nodejs',
            context_data: contextData,
            server_context: { platform: server.platform || process.platform, runtime: 'node' },
        };
        const body = JSON.stringify(payload);
        const urlPath = namedPaths.named_paths_context_upload;
        const headers = await signRequest('POST', urlPath, body, { 'Content-Type': 'application/json' });
        const endpoint = buildApiEndpoint(urlPath);
        const r = await fetch(endpoint, { method: 'POST', headers, body });
        if (r.status === 413) {
            console.warn('[patcherly] Context upload rejected (413 payload too large); try minimal consent');
            return;
        }
        if (r.ok) contextLastUpload = now;
    } catch (e) {
        // Non-critical - soft-fail, never crash agent
    }
}

/**
 * Customer app root for post-apply `npm test`.
 * Prefer PATCHERLY_TARGET_ROOTS (skip backup root + connector install dir).
 * Demo agents `cd /connector` before start - never treat the connector package as the app.
 */
function resolveCustomerAppRootForTests() {
    const connectorDir = path.resolve(__dirname);
    const backupRoot = process.env.PATCHERLY_BACKUP_ROOT
        ? path.resolve(String(process.env.PATCHERLY_BACKUP_ROOT))
        : '';
    const configured = process.env.PATCHERLY_TARGET_ROOTS || '';
    const candidates = [];
    for (const root of configured.split(path.delimiter).map((p) => p && p.trim()).filter(Boolean)) {
        const resolved = path.resolve(root);
        if (!candidates.includes(resolved)) candidates.push(resolved);
    }
    const cwdReal = path.resolve(process.cwd());
    if (!candidates.includes(cwdReal)) candidates.push(cwdReal);

    const isConnectorPackage = (dir) => {
        if (dir === connectorDir) return true;
        try {
            const pkgPath = path.join(dir, 'package.json');
            if (!fs.existsSync(pkgPath)) return false;
            const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
            return pkg && pkg.name === '@patcherly/nodejs-connector';
        } catch {
            return false;
        }
    };

    for (const dir of candidates) {
        if (backupRoot && dir === backupRoot) continue;
        if (isConnectorPackage(dir)) continue;
        return dir;
    }
    return null;
}

/** True if appRoot package.json defines a non-empty scripts.test (never the connector package). */
function packageJsonHasTestScript(appRoot) {
    try {
        if (!appRoot) return false;
        const pkgPath = path.join(appRoot, 'package.json');
        if (!fs.existsSync(pkgPath)) return false;
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg && pkg.name === '@patcherly/nodejs-connector') return false;
        const test = pkg.scripts && pkg.scripts.test;
        return typeof test === 'string' && test.trim() !== '';
    } catch {
        return false;
    }
}

/**
 * Hard timeout (ms) for customer `npm test` after apply. Prevents status stuck on
 * applying/Verifying when scripts.test hangs. Override via PATCHERLY_NPM_TEST_TIMEOUT_MS.
 */
function npmTestTimeoutMs() {
    const raw = process.env.PATCHERLY_NPM_TEST_TIMEOUT_MS;
    const n = raw != null && String(raw).trim() !== '' ? parseInt(String(raw), 10) : 60000;
    if (!Number.isFinite(n) || n < 1000) return 60000;
    return Math.min(n, 600000);
}

/**
 * Run `npm test` with a hard wall-clock timeout. Kills the process tree on timeout
 * so grandchild node test runners cannot leave the agent hung forever.
 * @returns {{ ok: boolean, timedOut?: boolean, error?: string }}
 */
function runNpmTestWithHardTimeout(appRoot, timeoutMs) {
    const { spawnSync } = require('child_process');
    const res = spawnSync('npm', ['test'], {
        encoding: 'utf8',
        cwd: appRoot,
        timeout: timeoutMs,
        killSignal: 'SIGKILL',
        env: buildPostApplyChildEnv(process.env),
    });
    if (res.error && res.error.code === 'ETIMEDOUT') {
        return {
            ok: false,
            timedOut: true,
            error: `npm test exceeded hard timeout of ${timeoutMs}ms`,
        };
    }
    if (res.error) {
        return { ok: false, error: (res.error.message || String(res.error)).slice(0, 500) };
    }
    if (res.status === 0) {
        return { ok: true };
    }
    const detail = [res.stderr, res.stdout].filter(Boolean).join('\n').slice(0, 500)
        || `npm test exited ${res.status}`;
    return { ok: false, error: detail };
}

/**
 * Run tests (npm test if package.json has a test script, else skip) and POST to /v1/errors/{id}/test/results.
 * Always reports (pass/fail/skip) so advanced_agent_testing cannot leave status on applying forever.
 */
async function runTestsAndReport(errorId, applySuccess) {
    try {
        let totalTests = 0;
        let passed = 0;
        let failed = 0;
        let skipped = 0;
        let resultsList = [];
        let framework = 'npm';
        const appRoot = resolveCustomerAppRootForTests();
        if (!packageJsonHasTestScript(appRoot)) {
            totalTests = 1;
            passed = 0;
            failed = 0;
            skipped = 1;
            resultsList = [{
                test_name: 'npm_test',
                status: 'skipped',
                duration: 0,
                message: appRoot
                    ? 'No scripts.test in package.json; npm test not run'
                    : 'No customer app root for npm test; skipped',
            }];
        } else {
            const timeoutMs = npmTestTimeoutMs();
            const run = runNpmTestWithHardTimeout(appRoot, timeoutMs);
            totalTests = 1;
            if (run.ok) {
                passed = 1;
                failed = 0;
                resultsList = [{ test_name: 'npm_test', status: 'passed', duration: 0, message: 'npm test completed' }];
            } else {
                passed = 0;
                failed = 1;
                resultsList = [{
                    test_name: 'npm_test',
                    status: 'failed',
                    duration: 0,
                    error: (run.error || 'npm test failed').slice(0, 500),
                    timed_out: !!run.timedOut,
                }];
            }
        }
        const payload = {
            error_id: errorId,
            total_tests: totalTests,
            passed,
            failed,
            skipped,
            execution_time: 0,
            results: resultsList,
            framework,
            language: 'javascript',
            executed_by: 'agent',
        };
        const path = appPath('errors', String(errorId), 'test', 'results');
        const body = JSON.stringify(payload);
        const headers = await signRequest('POST', path, body, { 'Content-Type': 'application/json' });
        const endpoint = buildApiEndpoint(path);
        const r = await fetch(endpoint, { method: 'POST', headers, body });
        if (r.status === 402) return; // Entitlement not enabled
        if (!r.ok) console.warn('test/results POST failed:', r.status);
        else console.log(`Test results reported: ${passed} passed, ${failed} failed, ${skipped} skipped`);
    } catch (e) {
        // Fallback: synthetic result
        try {
            const payload = {
                error_id: errorId,
                total_tests: 1,
                passed: applySuccess ? 1 : 0,
                failed: applySuccess ? 0 : 1,
                skipped: 0,
                execution_time: 0,
                results: [{ test_name: 'connector_smoke', status: applySuccess ? 'passed' : 'failed', duration: 0, message: applySuccess ? 'Apply success' : 'Apply failed or rolled back' }],
                framework: 'connector_smoke',
                language: 'javascript',
                executed_by: 'agent',
            };
            const path = appPath('errors', String(errorId), 'test', 'results');
            const body = JSON.stringify(payload);
            const headers = await signRequest('POST', path, body, { 'Content-Type': 'application/json' });
            const endpoint = buildApiEndpoint(path);
            await fetch(endpoint, { method: 'POST', headers, body });
        } catch (err) {
            console.warn('Run tests and report failed:', err.message);
        }
    }
}

async function updateExcludePaths() {
    // Update exclude_paths from connector-status endpoint if cache is stale
    const currentTime = Date.now();
    if (currentTime - EXCLUDE_PATHS_CACHE_TIME < EXCLUDE_PATHS_CACHE_TTL_MS) {
        return; // Cache still valid
    }
    try {
        const statusPath = connectorStatusPathWithVersion();
        const signedHeaders = await signRequest('GET', statusPath, '');
        const endpoint = buildApiEndpoint(statusPath);
        const r = await fetch(endpoint, { headers: signedHeaders });
        if (!r.ok) return;
        const j = await r.json();
        if (j.exclude_paths) {
            EXCLUDE_PATHS = j.exclude_paths;
            EXCLUDE_PATHS_CACHE_TIME = currentTime;
            // Update cache file
            try {
                if (fs.existsSync(IDS_PATH)) {
                    const d = JSON.parse(fs.readFileSync(IDS_PATH, 'utf8'));
                    d.exclude_paths = EXCLUDE_PATHS;
                    d.exclude_paths_cache_time = EXCLUDE_PATHS_CACHE_TIME;
                    fs.writeFileSync(IDS_PATH, JSON.stringify(d, null, 2));
                }
            } catch (e) {
                // Non-critical
            }
        }
        const reconnect = j.reconnect && typeof j.reconnect === 'object' ? j.reconnect : {};
        const phase = typeof reconnect.phase === 'string' ? reconnect.phase : '';
        const pendingUpdate = j.connector_update && typeof j.connector_update === 'object';
        EXCLUDE_PATHS_CACHE_TTL_MS =
            phase === 'soft_hold' || phase === 'server_retrying' || pendingUpdate
                ? EXCLUDE_PATHS_CACHE_TTL_RECONNECT_MS
                : EXCLUDE_PATHS_CACHE_TTL_DEFAULT_MS;
        const nudgeAt = typeof reconnect.nudge_requested_at === 'string' ? reconnect.nudge_requested_at : '';
        if (nudgeAt && nudgeAt !== LAST_RECONNECT_NUDGE_AT) {
            LAST_RECONNECT_NUDGE_AT = nudgeAt;
            try {
                const oauth = require('./oauth_client');
                const store = new CredentialStore();
                const clientId =
                    process.env.PATCHERLY_OAUTH_CLIENT_ID ||
                    process.env.PATCHERLY_CLIENT_ID ||
                    'patcherly-connector-nodejs';
                const fresh = await oauth.ensureFreshToken({
                    apiBase: CENTRAL_SERVER_URL,
                    clientId,
                    store,
                });
                await oauth.signalReconnectRecoveredBestEffort({
                    apiBase: CENTRAL_SERVER_URL,
                    accessToken: fresh && fresh.access_token,
                    hmacSecret: fresh && fresh.hmac_secret,
                    hmacKid: fresh && fresh.hmac_secret_id,
                });
            } catch (_) {
                // Non-critical - next poll / heartbeat can recover
            }
        }
        // Archive self-update: suppress only under Protection mode / Pause.
        if (pendingUpdate && !j.protection_mode_active) {
            await maybeApplyConnectorUpdate(j.connector_update);
        }
        if (j.log_readiness_pending) {
            await maybeReportLogReadiness();
        }
        // Dashboard "Request refresh": re-collect site context now (the upload clears the request).
        if (j.context_refresh_requested) {
            await collectAndUploadContext({ force: true }).catch(() => {});
        }
        await maybeSendHistorySummary();
    } catch (e) {
        // Non-critical
    }
}

let logReadinessInflight = false;

/** Readiness-only ~64KiB sample → report. Does not enqueue ingest or move EOF offsets. */
async function maybeReportLogReadiness() {
    if (!TARGET_ID || logReadinessInflight) return;
    logReadinessInflight = true;
    try {
        const paths = (
            Array.isArray(SERVER_LOG_PATHS) && SERVER_LOG_PATHS.length ? SERVER_LOG_PATHS : [LOG_FILE]
        ).filter((p) => typeof p === 'string' && p.trim());
        let samplePath = null;
        let events = [];
        for (const logPath of paths) {
            try {
                if (!fs.existsSync(logPath)) continue;
                samplePath = logPath;
                const st = fs.statSync(logPath);
                const start = Math.max(0, st.size - 65536);
                const fd = fs.openSync(logPath, 'r');
                try {
                    const buf = Buffer.alloc(Math.min(65536, Math.max(0, st.size - start)));
                    if (buf.length > 0) fs.readSync(fd, buf, 0, buf.length, start);
                    const text = buf.toString('utf8');
                    events = text.split(/\r?\n/).filter((ln) => ln.trim()).slice(-40);
                } finally {
                    fs.closeSync(fd);
                }
                break;
            } catch (_) {
                events = [];
            }
        }
        const pathSuffix = appPath('targets', String(TARGET_ID), 'connector-log-readiness-report');
        const payload = { path: samplePath, events, trigger: 'connector' };
        const body = JSON.stringify(payload);
        const endpoint = buildApiEndpoint(pathSuffix);
        const headers = await signRequest('POST', pathSuffix, body, { 'Content-Type': 'application/json' });
        const r = await fetch(endpoint, {
            method: 'POST',
            headers: { ...headers, 'Content-Type': 'application/json' },
            body,
        });
        if (!r.ok) {
            console.debug('log readiness report failed', r.status);
        }
    } catch (exc) {
        console.debug('log readiness report error', exc && exc.message ? exc.message : exc);
    } finally {
        logReadinessInflight = false;
    }
}

let historySummaryDone = false;

/**
 * One-time log history summary for the dashboard first-run setup: asks the API
 * whether to scan, reads the end of each monitored log, groups the error lines
 * of the last days (sanitized) and sends one summary. Never ingested as errors.
 * The API answers scan=false once a summary exists, so a restart does not resend.
 */
async function maybeSendHistorySummary() {
    if (historySummaryDone || !TARGET_ID) return;
    const base = appPath('targets', String(TARGET_ID), 'history-summary');
    try {
        const reqPath = `${base}/request`;
        const reqHeaders = await signRequest('GET', reqPath, '', { 'Content-Type': 'application/json' });
        const r = await fetch(buildApiEndpoint(reqPath), { method: 'GET', headers: reqHeaders });
        if (r.status === 404) {
            historySummaryDone = true;
            return;
        }
        if (!r.ok) return;
        const req = await r.json();
        if (!req || !req.scan) {
            historySummaryDone = true;
            return;
        }
        const { groupHistoryEvents, readLogTail } = require('./lib/history_summary.js');
        const paths = monitoredLogPaths().filter((p) => {
            try {
                validateLogPath(p);
                return fs.existsSync(p);
            } catch (_) {
                return false;
            }
        });
        const budget = paths.length ? Math.floor((Number(req.max_bytes) || 2097152) / paths.length) : 0;
        const events = [];
        for (const p of paths) {
            for (const ev of extractErrorContext(readLogTail(p, budget))) {
                events.push(sanitizeLogLineForIngest(ev));
            }
        }
        const windowDays = Math.max(1, Number(req.window_days) || 30);
        const groups = groupHistoryEvents(events, Date.now() - windowDays * 86400000, Number(req.max_groups) || 200);
        const body = JSON.stringify({ window_days: windowDays, groups });
        const headers = await signRequest('POST', base, body, { 'Content-Type': 'application/json' });
        const resp = await fetch(buildApiEndpoint(base), {
            method: 'POST',
            headers: { ...headers, 'Content-Type': 'application/json' },
            body,
        });
        if (resp.ok || resp.status === 404 || resp.status === 409) historySummaryDone = true;
    } catch (exc) {
        console.debug('history summary error', exc && exc.message ? exc.message : exc);
    }
}

/** Download+verify CDN archive when status returns connector_update intent. */
async function maybeApplyConnectorUpdate(intent) {
    if (!intent || typeof intent !== 'object' || !TARGET_ID) return;
    if (applyRestartBusy) {
        console.log('Skipping connector self-update while apply lock is held');
        return;
    }
    try {
        const selfUpdate = require('./lib/self_update.js');
        const result = await selfUpdate.applyArchiveUpdate(intent, {
            currentVersion: PATCHERLY_CONNECTOR_VERSION,
        });
        await reportConnectorUpdate({
            ok: result.ok,
            version: result.version,
            error: result.ok ? null : result.reason,
            reason: result.ok ? intent.reason : result.reason,
        });
        if (result.ok) {
            selfUpdate.scheduleRestartBestEffort();
        }
    } catch (exc) {
        console.warn('Connector self-update failed:', exc && exc.message ? exc.message : exc);
        try {
            await reportConnectorUpdate({
                ok: false,
                version: null,
                error: exc && exc.name ? exc.name : 'Error',
                reason: 'error',
            });
        } catch (_) {
            // ignore
        }
    }
}

async function reportConnectorUpdate({ ok, version, error, reason }) {
    if (!TARGET_ID) return;
    const reportPath = appPath('targets', String(TARGET_ID), 'connector-update-report');
    const payload = { ok: Boolean(ok) };
    if (version != null) payload.version = version;
    if (error != null) payload.error = error;
    if (typeof reason === 'string') payload.reason = reason;
    const body = JSON.stringify(payload);
    const headers = await signRequest('POST', reportPath, body, { 'Content-Type': 'application/json' });
    const endpoint = buildApiEndpoint(reportPath);
    const r = await fetch(endpoint, { method: 'POST', headers, body });
    if (!r.ok) {
        console.warn('connector-update-report failed:', r.status);
    }
}

/** Monitoring exclude floor when connector-status cache is empty (align with server DEFAULT_EXCLUDE_PATHS). */
const DEFAULT_MONITORING_EXCLUDE_PATHS = [
    '/vendor/',
    '/node_modules/',
    '**/vendor/**',
    '**/node_modules/**',
    '*.tmp',
    '/.git/',
    '/.svn/',
    '/.hg/',
    '.apr_backups/',
    '**/.apr_backups/**',
    'apr_queue.jsonl',
    'apr_ids.json',
    '.patcherly_backups/',
    '**/.patcherly_backups/**',
    'patcherly_queue.jsonl',
    'patcherly_ids.json',
];

function effectiveExcludePaths() {
    if (EXCLUDE_PATHS && EXCLUDE_PATHS.length > 0) {
        return EXCLUDE_PATHS;
    }
    return DEFAULT_MONITORING_EXCLUDE_PATHS;
}

function isPathExcluded(filePath) {
    // Check if a file path matches any exclusion pattern (PRIMARY filtering).
    // Never no-op when the API cache is empty — apply the monitoring floor.
    const excludePaths = effectiveExcludePaths();
    if (!excludePaths || excludePaths.length === 0) {
        return false;
    }
    
    const path = require('path');
    const normalizedPath = path.posix.normalize(filePath);
    
    for (const pattern of excludePaths) {
        if (!pattern) continue;
        
        const normalizedPattern = path.posix.normalize(pattern);
        
        // Check exact match
        if (normalizedPath === normalizedPattern || filePath === pattern) {
            return true;
        }
        
        // Simple glob matching (basic implementation)
        const regexPattern = normalizedPattern
            .replace(/\*\*/g, '.*')
            .replace(/\*/g, '[^/]*')
            .replace(/\?/g, '.');
        const regex = new RegExp(`^${regexPattern}$`);
        if (regex.test(normalizedPath) || regex.test(filePath)) {
            return true;
        }
        
        // Check if pattern appears in path
        const patternClean = normalizedPattern.replace(/\/$/, '');
        if (patternClean && (normalizedPath.includes(patternClean) || filePath.includes(patternClean))) {
            // For directory patterns ending with /, check directory match
            if (pattern.endsWith('/') || normalizedPattern.endsWith('/')) {
                const pathParts = normalizedPath.split('/');
                const patternParts = patternClean.split('/');
                for (let i = 0; i <= pathParts.length - patternParts.length; i++) {
                    if (pathParts.slice(i, i + patternParts.length).join('/') === patternParts.join('/')) {
                        return true;
                    }
                }
            } else {
                // For file patterns
                if (normalizedPath.includes(patternClean) || filePath.includes(patternClean)) {
                    return true;
                }
            }
        }
    }
    
    return false;
}

function extractFilePath(errorContext) {
    // Prefer deepest useful frame - shared with fileContextReader.extractSourceLocation.
    // eslint-disable-next-line global-require
    const { extractSourceLocation } = require('./lib/fileContextReader.js');
    return extractSourceLocation(errorContext).path;
}

// Optional minimal API server for file content retrieval (for AI analysis)
// Start with: node patcherly_agent.js --api
function startApiServer() {
    const http = require('http');
    const url = require('url');
    const { sanitizeSensitiveData, toAbsoluteRanges } = require('./sanitizer');
    
    const server = http.createServer(async (req, res) => {
        const parsedUrl = url.parse(req.url, true);
        const pathname = parsedUrl.pathname;
        
        res.setHeader('Content-Type', 'application/json');
        
        // File content endpoint for AI analysis
        // SECURITY: HMAC contract matches Patcherly API outbound signing and WordPress
        // (X-Patcherly-Timestamp / X-Patcherly-Signature, canonical /api/file-content).
        // Bearer is not required — the central API stores only hashed access tokens
        // and cannot send Authorization; HMAC is the strongest auth for this callback.
        if (pathname === namedPaths.connector_contract_file_content && req.method === 'POST') {
            let body = '';
            req.on('data', chunk => {
                body += chunk.toString();
            });
            req.on('end', () => {
                try {
                    let creds;
                    try {
                        const store = new CredentialStore();
                        creds = store.load();
                    } catch (e) {
                        res.writeHead(503);
                        res.end(JSON.stringify({ success: false, error: 'Service unavailable: credential store error' }));
                        return;
                    }
                    const hmacSecret = creds && creds.hmac_secret;
                    if (!hmacSecret) {
                        res.writeHead(401);
                        res.end(JSON.stringify({ success: false, error: 'Unauthorized: connector not paired' }));
                        return;
                    }
                    const signature = req.headers['x-patcherly-signature'] || '';
                    const timestamp = req.headers['x-patcherly-timestamp'] || '';
                    if (!signature || !timestamp) {
                        res.writeHead(401);
                        res.end(JSON.stringify({ success: false, error: 'Unauthorized: missing signature headers' }));
                        return;
                    }
                    const ts = Number(timestamp);
                    if (!Number.isFinite(ts)) {
                        res.writeHead(401);
                        res.end(JSON.stringify({ success: false, error: 'Unauthorized: invalid timestamp' }));
                        return;
                    }
                    if (Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) {
                        res.writeHead(401);
                        res.end(JSON.stringify({ success: false, error: 'Unauthorized: timestamp expired' }));
                        return;
                    }
                    const canonPath = namedPaths.connector_contract_file_content;
                    const canonical = `POST\n${canonPath}\n${timestamp}\n${body}`;
                    const expected = crypto.createHmac('sha256', hmacSecret).update(canonical, 'utf8').digest('hex');
                    try {
                        const a = Buffer.from(expected, 'utf8');
                        const b = Buffer.from(String(signature), 'utf8');
                        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
                            res.writeHead(401);
                            res.end(JSON.stringify({ success: false, error: 'Unauthorized: invalid signature' }));
                            return;
                        }
                    } catch (_) {
                        res.writeHead(401);
                        res.end(JSON.stringify({ success: false, error: 'Unauthorized: invalid signature' }));
                        return;
                    }

                    const payload = JSON.parse(body);
                    
                    if (!payload.file_path) {
                        res.writeHead(400);
                        res.end(JSON.stringify({ success: false, error: 'Missing file_path' }));
                        return;
                    }
                    if (!payload.error_id || !String(payload.error_id).trim()) {
                        res.writeHead(400);
                        res.end(JSON.stringify({ success: false, error: 'Missing error_id' }));
                        return;
                    }
                    
                    const filePath = payload.file_path;
                    const lineNumber = payload.line_number || null;
                    const contextLines = payload.context_lines || 50;
                    
                    // Validate file path (traversal + symlink escape); same allowlist as patch apply
                    const candidate = path.resolve(filePath);
                    if (!fs.existsSync(candidate)) {
                        res.writeHead(404);
                        res.end(JSON.stringify({ success: false, error: 'File not found' }));
                        return;
                    }
                    let canon;
                    try {
                        canon = fs.realpathSync.native(candidate);
                    } catch {
                        res.writeHead(400);
                        res.end(JSON.stringify({ success: false, error: 'Invalid path' }));
                        return;
                    }
                    if (!patchApplicator.isPathWithinAllowedRoots(canon)) {
                        res.writeHead(403);
                        res.end(JSON.stringify({ success: false, error: 'Path outside allowed project roots' }));
                        return;
                    }
                    
                    // Read file
                    const content = fs.readFileSync(canon, 'utf8');
                    const lines = content.split('\n');
                    const totalLines = lines.length;
                    
                    // Extract relevant lines
                    let startLine = 1;
                    let endLine = totalLines;
                    
                    if (lineNumber !== null) {
                        startLine = Math.max(1, lineNumber - contextLines);
                        endLine = Math.min(totalLines, lineNumber + contextLines);
                    }
                    
                    const extractedLines = lines.slice(startLine - 1, endLine);
                    const extractedContent = extractedLines.join('\n');
                    
                    // Sanitize content
                    const result = sanitizeSensitiveData(extractedContent);
                    
                    res.writeHead(200);
                    res.end(JSON.stringify({
                        success: true,
                        content: result.sanitized_content,
                        redacted_ranges: toAbsoluteRanges(result.redacted_lines, startLine),
                        start_line: startLine,
                        end_line: endLine,
                        total_lines: totalLines,
                        file_path: filePath
                    }));
                } catch (error) {
                    res.writeHead(500);
                    res.end(JSON.stringify({ success: false, error: error.message }));
                }
            });
        } else {
            res.writeHead(404);
            res.end(JSON.stringify({ error: 'Not found' }));
        }
    });
    
    const port = 8084;
    // Bind to 127.0.0.1 explicitly: without a host argument Node listens on every
    // interface (0.0.0.0 / ::), which would expose this endpoint to anything that
    // can reach the host. The API key + HMAC + timestamp gates above remain the
    // primary control, but defence-in-depth says this server is a local-process
    // helper, not a network service.
    server.listen(port, '127.0.0.1', () => {
        console.log(`API server listening on http://127.0.0.1:${port}`);
        console.log('Endpoints:');
        console.log('  POST /api/file-content - Get sanitized file content for AI analysis');
    });
}

// Monitor the log file for changes.
//
// v1.47 hardening: never auto-create the log file. A compromised dashboard
// tenant could otherwise abuse this to create empty files at arbitrary paths
// under the connector's UID. Also runs validateLogPath() to refuse NUL,
// traversal, and out-of-allow-list resolutions (symlink escape included).
//
// Prefer size-polling (PHP/Python parity). ``fs.watch`` alone misses appends on
// Docker Desktop Windows bind mounts and some Dropbox/sync folders - pairing
// can look healthy while boom→work never ingests.
function monitoredLogPaths() {
    const paths = (SERVER_LOG_PATHS && SERVER_LOG_PATHS.length)
        ? SERVER_LOG_PATHS
        : [];
    // Prefer LOG_FILE / DEMO_LOG_PATH first so a live demo log is tailed even
    // when every server preset was dropped by validateLogPath.
    const primary = LOG_FILE || process.env.DEMO_LOG_PATH || '';
    const ordered = primary ? [primary, ...paths] : paths;
    const out = [];
    const seen = new Set();
    for (const p of ordered) {
        if (!p || seen.has(p)) continue;
        seen.add(p);
        out.push(p);
    }
    return out;
}

function consumeNewLogBytesForPath(logPath) {
    let data;
    let st;
    try {
        st = fs.statSync(logPath);
        data = fs.readFileSync(logPath, 'utf8');
    } catch (err) {
        // Missing path is normal for unused presets; keep polling.
        return;
    }
    const buf = Buffer.from(data, 'utf8');
    const totalSize = buf.length;
    const mtimeMs = Number(st.mtimeMs) || 0;
    if (LOG_OFFSETS[logPath] === undefined) {
        // First observation starts at EOF (do not replay historical file).
        LOG_OFFSETS[logPath] = totalSize;
        LOG_MTIMES[logPath] = mtimeMs;
        return;
    }
    let lastSize = LOG_OFFSETS[logPath] || 0;
    const lastMtime = LOG_MTIMES[logPath] || 0;
    if (totalSize < lastSize) {
        lastSize = 0; // truncated / rotated
        logEventCarry.clear(logPath);
    } else if (
        totalSize === lastSize &&
        lastMtime > 0 &&
        mtimeMs > lastMtime + 0.001
    ) {
        lastSize = 0;
        logEventCarry.clear(logPath);
    }
    let appended = '';
    if (totalSize > lastSize) {
        appended = buf.slice(lastSize, totalSize).toString('utf8');
        LOG_OFFSETS[logPath] = totalSize;
    }
    LOG_MTIMES[logPath] = mtimeMs;

    const rawLines = appended ? appended.split(/\r?\n/) : [];
    const lines = [];
    const hadTrailingNewline = !appended || /(?:\r?\n)$/.test(appended);
    for (let i = 0; i < rawLines.length; i++) {
        const rawLine = rawLines[i];
        if (hadTrailingNewline && i === rawLines.length - 1 && rawLine === '') continue;
        for (const occurrence of splitLogOccurrences(rawLine)) {
            lines.push(occurrence);
        }
    }

    const errorEvents = logEventCarry.ingestNewLines(logPath, lines);
    if (errorEvents.length > 0) {
        errorEvents.forEach((ctx) => processError(ctx));
    }
}

function consumeNewLogBytes() {
    for (const p of monitoredLogPaths()) {
        try {
            validateLogPath(p);
        } catch (e) {
            continue;
        }
        consumeNewLogBytesForPath(p);
    }
}

function monitorLogs() {
    const paths = monitoredLogPaths();
    if (!paths.length) {
        console.warn('No log paths to monitor');
        return;
    }
    console.log(`Monitoring log file(s): ${paths.join(', ')}`);

    for (const p of paths) {
        try {
            validateLogPath(p);
        } catch (e) {
            console.error(`Refusing to monitor invalid log path "${p}": ${e.message}`);
            continue;
        }
        if (!fs.existsSync(p)) {
            continue;
        }
        try {
            fs.watch(p, () => {
                consumeNewLogBytesForPath(p);
            });
        } catch (e) {
            console.warn(`fs.watch unavailable for ${p}: ${e.message || e}`);
        }
    }

    const pollMs = Math.max(
        1000,
        parseInt(process.env.PATCHERLY_LOG_POLL_MS || '2000', 10) || 2000,
    );
    setInterval(() => {
        consumeNewLogBytes();
    }, pollMs);
}

/**
 * Split bundled timestamp-prefixed occurrences in one physical log line.
 */
function splitLogOccurrences(text) {
    // Preserve leading whitespace - stack frames need indent for multi-line grouping.
    const raw = String(text || '').replace(/[\r\n]+$/, '');
    if (!raw.trim()) return [];
    const parts = raw.split(
        /(?=\[\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}|\[\d{1,2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2}:\d{2})/
    );
    const out = parts.map((p) => String(p).replace(/[\r\n]+$/, '')).filter((p) => p.trim());
    return out.length ? out : [raw];
}

/**
 * Extract multi-line error events (stack traces, PHP Fatal, Node Error, etc.).
 * Returns array of strings, each string is one full error event.
 * Incomplete trailing blocks are held by logEventCarry in consumeNewLogBytes.
 */
function extractErrorContext(logData) {
    const rawLines = String(logData || '').split(/\r?\n/);
    const lines = [];
    for (const rawLine of rawLines) {
        for (const occurrence of splitLogOccurrences(rawLine)) {
            lines.push(occurrence);
        }
    }
    while (lines.length && lines[lines.length - 1] === '') lines.pop();
    const { events, leftover } = extractErrorEventsPartitioned(lines, {
        holdIncomplete: false,
    });
    if (leftover.length) events.push(leftover.join('\n'));
    return events;
}

function parseManifestYaml(text) {
    const s = String(text || '').trim();
    if (!s) throw new Error('empty_manifest');
    if (s.startsWith('{')) return JSON.parse(s);
    try {
        const yaml = require('yaml');
        return yaml.parse(s);
    } catch (e) {
        try {
            return require('js-yaml').load(s);
        } catch (e2) {
            throw new Error('yaml_parser_missing: npm install yaml (or js-yaml) in connectors/nodejs');
        }
    }
}

async function getPostApplyConnectorJson() {
    // Request is OAuth+HMAC signed; response is plain JSON (API does not sign
    // post-apply-config/connector - unlike GET /fix). Do not verify response HMAC.
    if (!TARGET_ID) return null;
    const tid = String(TARGET_ID).trim();
    const paPath = appPath('targets', String(tid), 'post-apply-config', 'connector');
    const signedHeaders = await signRequest('GET', paPath, '', { 'Content-Type': 'application/json' });
    const endpoint = buildApiEndpoint(paPath);
    let r;
    try {
        r = await fetch(endpoint, { headers: signedHeaders });
        if (!r.ok) return null;
    } catch (e) {
        console.warn('post-apply config fetch failed:', e.message);
        return null;
    }
    const responseBody = await r.text();
    try {
        return JSON.parse(responseBody);
    } catch (e) {
        console.warn('post-apply config JSON parse failed:', e.message);
        return null;
    }
}

async function runPostApplySteps(manifest, dryRun, allowedBinariesFromApi) {
    const stepsIn = Array.isArray(manifest.steps) ? manifest.steps : [];
    const wd = manifest.working_directory;
    const rootCwd = wd ? path.resolve(String(wd)) : process.cwd();
    const manifestDry = !!manifest.dry_run;
    const effectiveDry = dryRun || manifestDry;
    const logs = [];
    const stepResults = [];
    const allowedBins = resolvePostApplyAllowedBinaries(allowedBinariesFromApi);

    for (let i = 0; i < stepsIn.length; i++) {
        const step = stepsIn[i] && typeof stepsIn[i] === 'object' ? stepsIn[i] : {};
        const name = String(step.name || `step_${i + 1}`);
        const rawRun = step.run;
        const isArrayRun = Array.isArray(rawRun);
        const cmdString = isArrayRun ? '' : String(rawRun || '').trim();
        const timeoutS = Math.max(1, parseInt(step.timeout_seconds || '120', 10) || 120);
        const ignoreFailure = !!step.ignore_failure;

        if (!isArrayRun && !cmdString) {
            stepResults.push({ name, ok: false, rc: -1, error: 'empty_run' });
            if (!ignoreFailure) {
                return { failed: true, ran: true, dry_run: effectiveDry, steps: stepResults, message: `empty command in ${name}` };
            }
            continue;
        }
        if (effectiveDry) {
            const preview = isArrayRun ? rawRun.map(String).join(' ') : cmdString;
            logs.push(`[DRY-RUN] would execute (${name}): ${preview}`);
            stepResults.push({ name, ok: true, rc: 0, dry_run: true });
            continue;
        }

        // Build argv WITHOUT a shell. String-form enforces the shell-token
        // denylist on the raw command; array-form skips that scan (argv is
        // already split - `;` inside `node -e '…;…'` is data, not a shell
        // operator). Binary allowlist still applies to argv[0] for both.
        let argv;
        if (isArrayRun) {
            argv = rawRun.map((p) => String(p)).filter((p) => p.length > 0);
        } else {
            if (POST_APPLY_DENYLIST_TOKENS.some((tok) => cmdString.includes(tok))) {
                stepResults.push({ name, ok: false, rc: -4, error: 'unsafe_shell_tokens' });
                if (!ignoreFailure) {
                    return {
                        failed: true,
                        ran: true,
                        dry_run: false,
                        steps: stepResults,
                        message: `unsafe_command:${name}`,
                        log: logs.join('\n').slice(-8000),
                    };
                }
                continue;
            }
            argv = tokenizePostApplyCommand(cmdString);
            if (argv === null) {
                stepResults.push({ name, ok: false, rc: -5, error: 'unbalanced_quotes' });
                if (!ignoreFailure) {
                    return {
                        failed: true,
                        ran: true,
                        dry_run: false,
                        steps: stepResults,
                        message: `unsafe_command:${name}`,
                        log: logs.join('\n').slice(-8000),
                    };
                }
                continue;
            }
        }
        if (!argv || argv.length === 0) {
            stepResults.push({ name, ok: false, rc: -1, error: 'empty_run' });
            if (!ignoreFailure) {
                return { failed: true, ran: true, dry_run: false, steps: stepResults, message: `empty command in ${name}` };
            }
            continue;
        }
        const binBase = path.basename(String(argv[0])).toLowerCase();
        if (!isPostApplyBinaryAllowed(binBase, allowedBins)) {
            stepResults.push({ name, ok: false, rc: -6, error: 'binary_not_allowed' });
            if (!ignoreFailure) {
                return {
                    failed: true,
                    ran: true,
                    dry_run: false,
                    steps: stepResults,
                    message: `binary_not_allowed:${name}:${binBase}`,
                    log: logs.join('\n').slice(-8000),
                };
            }
            continue;
        }

        try {
            const [bin, ...args] = argv;
            const { stdout, stderr } = await execFileAsync(bin, args, {
                cwd: rootCwd,
                timeout: timeoutS * 1000,
                env: buildPostApplyChildEnv(process.env),
                maxBuffer: 4 * 1024 * 1024,
                shell: false,
            });
            if (stdout) logs.push(String(stdout).slice(0, 4000));
            if (stderr) logs.push(String(stderr).slice(0, 4000));
            stepResults.push({ name, ok: true, rc: 0 });
        } catch (err) {
            const rc = err.code != null && Number.isInteger(err.code) ? err.code : -3;
            const ok = false;
            if (err.stderr) logs.push(String(err.stderr).slice(0, 4000));
            stepResults.push({ name, ok, rc, error: String(err.message || err) });
            if (!ignoreFailure) {
                return {
                    failed: true,
                    ran: true,
                    dry_run: false,
                    steps: stepResults,
                    message: err.killed ? `step_timeout:${name}` : `step_failed:${name}`,
                    log: logs.join('\n').slice(-8000),
                };
            }
        }
    }
    return { failed: false, ran: true, dry_run: effectiveDry, steps: stepResults, log: logs.join('\n').slice(-8000) };
}

async function maybeRunPostApply(errorId, fixJson) {
    const envDry = ['1', 'true', 'yes', 'on'].includes(String(process.env.PATCHERLY_POST_APPLY_DRY_RUN || '').toLowerCase());
    const cfg = await getPostApplyConnectorJson();
    if (!cfg) return null;
    if (!cfg.enabled) {
        return { ran: false, skipped_reason: 'not_enabled', reason: cfg.reason };
    }
    if (cfg.restart_allowed === false) {
        return { ran: false, skipped_reason: 'rate_limit' };
    }
    const eid = String(errorId).trim();
    if (postApplySuccessErrorIds.has(eid)) {
        return { ran: false, skipped_reason: 'already_restarted_for_error', message: 'already_restarted_for_error' };
    }
    const restartRequired = fixJson.restart_required;
    const myaml = cfg.manifest_yaml;
    if (!myaml || !String(myaml).trim()) {
        return { ran: false, skipped_reason: 'no_manifest' };
    }
    const expectedSha = (cfg.content_sha256 && String(cfg.content_sha256).trim().toLowerCase()) || '';
    if (expectedSha) {
        const actual = crypto.createHash('sha256').update(Buffer.from(myaml, 'utf8')).digest('hex').toLowerCase();
        if (actual !== expectedSha) {
            console.error('post-apply manifest content_sha256 mismatch - refusing to run steps');
            return { failed: true, ran: false, message: 'content_sha256_mismatch' };
        }
    }
    let manifest;
    try {
        manifest = parseManifestYaml(myaml);
    } catch (e) {
        return { failed: true, ran: false, message: String(e.message || e) };
    }
    if (!manifest || typeof manifest !== 'object') {
        return { failed: true, ran: false, message: 'manifest_not_mapping' };
    }
    const when = String(manifest.when || 'on_fix_success_if_restart_required').trim();
    if (when === 'on_fix_success_if_restart_required' && restartRequired === false) {
        return { ran: false, skipped_reason: 'restart_not_required' };
    }
    const telemetry = await runPostApplySteps(
        manifest,
        envDry,
        Array.isArray(cfg.allowed_binaries) ? cfg.allowed_binaries : null,
    );
    telemetry.error_id = errorId;
    if (!telemetry.failed && telemetry.ran !== false) {
        postApplySuccessErrorIds.add(eid);
    }
    return telemetry;
}

/**
 * Start durable analysis (analyze-async) and wait for a terminal outcome via
 * analysis-wait long-polls. The central API owns retries; this helper sleeps
 * locally on retry_after_seconds between polls - no tight API spam.
 */
async function analyzeAndWait(errorId) {
    const maxWallMs = 8 * 60 * 60 * 1000;
    const started = Date.now();
    const startPath = appPath('errors', String(errorId), 'analyze-async');
    // Sign and send an empty body - must match (HMAC covers body). Do not send '{}'
    // while signing '' (that 401s as Missing/invalid X-Patcherly-Signature).
    const startHeaders = await signRequest('POST', startPath, '', { 'Content-Type': 'application/json' });
    const startEndpoint = buildApiEndpoint(startPath);
    const startResp = await fetch(startEndpoint, { method: 'POST', headers: startHeaders });
    if (handleProtectionModeHttp(startResp.status, await startResp.clone().text())) {
        return { terminal: false, status: 'protection_mode', error_id: errorId };
    }
    if (!startResp.ok) {
        throw new Error(`analyze-async failed: ${startResp.status}`);
    }

    const waitBasePath = appPath('errors', String(errorId), 'analysis-wait');
    const waitSignPath = `${waitBasePath}?timeout=30`;
    while (Date.now() - started < maxWallMs) {
        const waitEndpoint = `${buildApiEndpoint(waitBasePath)}?timeout=30`;
        const waitHeaders = await signRequest('GET', waitSignPath, '', {});
        const waitResp = await fetch(waitEndpoint, { method: 'GET', headers: waitHeaders });
        if (handleProtectionModeHttp(waitResp.status, await waitResp.clone().text())) {
            return { terminal: false, status: 'protection_mode', error_id: errorId };
        }
        if (!waitResp.ok) {
            throw new Error(`analysis-wait failed: ${waitResp.status}`);
        }
        const data = await waitResp.json();
        if (data.terminal) {
            return data;
        }
        const sleepSec = Math.max(5, Number(data.retry_after_seconds) || 30);
        await new Promise((resolve) => setTimeout(resolve, sleepSec * 1000));
    }
    throw new Error(`analysis-wait exceeded 8h wall clock for error ${errorId}`);
}

async function processError(errorContext) {
    console.log('Processing error with context:', errorContext);
    try {
        if (isProtectionModeStandby()) {
            console.log('Site silence standby active (protection mode or Pause); skipping ingest/fix for this error.');
            return;
        }
        await new Promise(resolve=>loadOrDiscoverIds(resolve));

        // Upload environment context (throttled) for better AI analysis
        await collectAndUploadContext();
        
        // Update exclude_paths if cache is stale
        await updateExcludePaths();
        
        // PRIMARY FILTERING: require extractable source path; skip excluded paths
        const filePath = extractFilePath(errorContext);
        if (!filePath) {
            return; // Not ingestable - no file to back up or patch
        }
        if (isPathExcluded(filePath)) {
            console.log(`Error from excluded path skipped: ${filePath}`);
            return; // Skip ingestion entirely - don't send to server
        }

        // ingest (errorContext is string or object; server expects log_line string)
        const logLine = typeof errorContext === 'string' ? errorContext : JSON.stringify(errorContext);
        const logLineSanitized = sanitizeLogLineForIngest(logLine);
        if (shouldSkipLogLineForIngest(logLineSanitized)) {
            console.log('Non-error log noise skipped.');
            return;
        }
        const payload = { log_line: logLineSanitized, source: 'log_monitor', capture_source: 'log_monitor' };
        Object.assign(payload, buildIngestSeverityFields(logLineSanitized));
        if (TENANT_ID && TARGET_ID){ payload.tenant_id = TENANT_ID; payload.target_id = TARGET_ID; }
        // Include code_language/code_framework for AI template selection and storage
        payload.code_language = detectLanguageForIngest();
        const fw = detectFrameworkForIngest(filePath);
        if (fw) payload.code_framework = fw;
        enrichIngestPayloadWithFileContext(payload, logLineSanitized, 'log_monitor', filePath);
        let item;
        try{
            const path1 = namedPaths.named_paths_errors_ingest;
            const body = JSON.stringify(payload);
            const signedHeaders = await signRequest('POST', path1, body, { 'Content-Type': 'application/json' });
            const endpoint1 = buildApiEndpoint(path1);
            const r1 = await fetch(endpoint1, { method: 'POST', headers: signedHeaders, body });
            if (handleProtectionModeHttp(r1.status, await r1.clone().text())) return;
            if (!r1.ok) throw new Error(`ingest failed: ${r1.status}`);
            item = await r1.json();
        }catch(e){
            await enqueue(payload);
            console.warn('Enqueued ingest due to network failure');
            return;
        }
        const errorId = item.id;
        // v1.49: auto_analyze and auto_apply are independent flags returned by the API.
        //   - auto_analyze=true,  auto_apply=true  -> full pipeline (analyze → approve → apply).
        //   - auto_analyze=true,  auto_apply=false -> analyze, then stop. Dashboard approves & applies.
        //   - auto_analyze=false                   -> stop after ingest. Dashboard runs everything.
        // Older API builds that don't return `auto_apply` default to false here, so the connector
        // stops after analyze rather than chain into auto-apply. The server-side approve gate
        // (409 auto_apply_not_enabled) is the authoritative safety net for any drift.
        const autoAnalyze = item.auto_analyze === true;
        const autoApply = item.auto_apply === true;
        const ingestedStatus = item.status || 'pending';

        if (!autoAnalyze || ['ignored', 'excluded', 'fixed', 'analysis_failed'].includes(ingestedStatus)) {
            console.log(`Auto-analysis not enabled or error skipped (status=${ingestedStatus}); stopping after ingest.`);
            return;
        }

        // analyze (always runs when autoAnalyze is true) - central retry via analyze-async + analysis-wait
        const analyzeOutcome = await analyzeAndWait(errorId);
        if (analyzeOutcome.status === 'analysis_failed') {
            console.warn('Analysis permanently failed after automatic retries; stopping auto-pipeline.');
            return;
        }
        if (analyzeOutcome.status === 'protection_mode') {
            return;
        }

        // v1.49: only chain into approve+apply when autoApply is also true. Otherwise the
        // human approves & applies the analyzed fix from the dashboard.
        if (!autoApply) {
            console.log('Auto-apply not enabled for this site; stopping after analyze. ' +
                'Review & approve from the dashboard.');
            return;
        }

        const waitStatus = String(analyzeOutcome.status || '');
        const alreadyApproved = ALREADY_APPROVED_APPLY_STATUSES.has(waitStatus);
        if (!alreadyApproved && !FIX_APPROVE_STATUSES.has(waitStatus)) {
            console.log(
                `Analysis finished without an approvable draft (status=${waitStatus || 'unknown'}); ` +
                    'stopping auto-pipeline.',
            );
            return;
        }

        if (alreadyApproved) {
            console.log(`Error already approved (status=${waitStatus}); fetching fix payload...`);
        } else {
            // Approve the fix before fetching it. Soft-stop on nested/top-level 409 codes.
            const pathApprove = appPath('errors', String(errorId), 'approve');
            const signedHeadersApprove = await signRequest('POST', pathApprove, '', { 'Content-Type': 'application/json' });
            const endpointApprove = buildApiEndpoint(pathApprove);
            const rApprove = await fetch(endpointApprove, { method: 'POST', headers: signedHeadersApprove });
            if (handleProtectionModeHttp(rApprove.status, await rApprove.clone().text())) return;
            if (rApprove.status === 409) {
                let parsed = {};
                try { parsed = await rApprove.json(); } catch (_) {}
                const detail = httpErrorDetail(parsed);
                const code = httpErrorCode(parsed);
                if (code === 'low_confidence_confirmation_required') {
                    console.warn(
                        `Fix confidence too low to auto-approve ` +
                        `(${detail.confidence ?? '?'}% < ${detail.threshold ?? '?'}%); ` +
                        'stopping auto-pipeline - review and approve from the dashboard.'
                    );
                    return;
                }
                if (code === 'auto_apply_not_enabled') {
                    console.warn(
                        'Auto-apply not enabled for this site (server-side gate); stopping ' +
                        'auto-pipeline - review and approve from the dashboard.'
                    );
                    return;
                }
                if (code === 'empty_fix') {
                    console.warn('No analysis fix available to approve (empty_fix); stopping auto-pipeline.');
                    return;
                }
                if (code === 'error_path_blocked') {
                    console.warn('Approve blocked by path rules (error_path_blocked); stopping auto-pipeline.');
                    return;
                }
                if (code === 'approve_requires_post_analysis') {
                    console.warn(
                        'Approve requires post-analysis status (approve_requires_post_analysis); ' +
                        'stopping auto-pipeline.',
                    );
                    return;
                }
                if (code && APPROVE_409_SOFT_STOP_CODES.has(code)) {
                    console.warn(`approve soft-stop (${code}); stopping auto-pipeline.`);
                    return;
                }
                console.warn(`approve returned 409 (${code || 'unknown'}); stopping auto-pipeline.`);
                return;
            }
            if (!rApprove.ok) throw new Error(`approve failed: ${rApprove.status}`);
            console.log('Fix approved; fetching fix payload...');
        }

        // get fix
        const path3 = appPath('errors', String(errorId), 'fix');
        const signedHeaders3 = await signRequest('GET', path3, '', { 'Content-Type': 'application/json' });
        const endpoint3 = buildApiEndpoint(path3);
        const r3 = await fetch(endpoint3, { headers: signedHeaders3 });
        if (handleProtectionModeHttp(r3.status, await r3.clone().text())) return;
        if (!r3.ok) throw new Error(`get fix failed: ${r3.status}`);
        
        // Get response body and headers for HMAC verification
        const responseBody = await r3.text();
        const responseSignature = r3.headers.get('X-Patcherly-Signature');
        const responseTimestamp = r3.headers.get('X-Patcherly-Timestamp');
        
        // Verify HMAC signature (MANDATORY - always required)
        if (!verifyResponseHmac('GET', path3, responseBody, responseSignature, responseTimestamp)) {
            throw new Error('HMAC signature verification failed for fix response - patch rejected for security');
        }
        
        const result = JSON.parse(responseBody);
        console.log('Fix result:', result);

        if (result && result.suspicious === true) {
            console.warn(SUSPICIOUS_REFUSAL_MSG);
            await postRefusedApplyResult(errorId, SUSPICIOUS_REFUSAL_MSG, 'suspicious patch');
            return;
        }

        // Fail-closed: missing/non-bool dry_run on /fix → treat as preview-only.
        const targetDryRun = result && typeof result.dry_run === 'boolean' ? result.dry_run : true;

        const fixText = result && typeof result.fix === 'string' ? result.fix.trim() : '';
        let applyResult = { success: false, message: 'empty_fix', backup_metadata: null };
        /** Set inside lock when a fix ran; used for optional delay before agent tests (same flow as Python). */
        let postApplyResult = null;
        if (!fixText) {
            const applyPayload = {
                success: false,
                fix_path: LOG_FILE,
                message: 'empty_fix',
            };
            const path4 = appPath('errors', String(errorId), 'fix', 'apply-result');
            const body = JSON.stringify(applyPayload);
            const signedHeaders4 = await signRequest('POST', path4, body, { 'Content-Type': 'application/json' });
            const endpoint4 = buildApiEndpoint(path4);
            try {
                const r4 = await fetch(endpoint4, { method: 'POST', headers: signedHeaders4, body });
                await reportApplyResultResponse('empty_fix', errorId, r4);
            } catch (e) {
                console.warn('apply-result (empty_fix) failed:', e.message || e);
            }
            return;
        }
        try {
            await withApplyRestartLock(async () => {
                applyResult = await applyFix(fixText, errorId, targetDryRun);
                // In dry-run we skip post-apply restart entirely (no writes happened, so a
                // restart would be misleading and could itself bounce the app).
                if (applyResult.success && !targetDryRun) {
                    postApplyResult = await maybeRunPostApply(errorId, result);
                }
                const applyPayload = {
                    success: applyResult.success,
                    fix_path: LOG_FILE,
                    message: applyResult.message,
                };
                if (applyResult.reason) {
                    applyPayload.reason = applyResult.reason;
                }
                if (targetDryRun) {
                    applyPayload.dry_run = true;
                }
                if (applyResult.backup_metadata) {
                    applyPayload.backup_path = applyResult.backup_metadata.backup_dir;
                }
                const filesAff =
                    (applyResult.backup_metadata && Array.isArray(applyResult.backup_metadata.files)
                        ? applyResult.backup_metadata.files
                        : null)
                    || extractFilesFromFix(fixText);
                if (filesAff && filesAff.length) {
                    applyPayload.files_affected = filesAff;
                }
                if (postApplyResult != null) applyPayload.post_apply = postApplyResult;
                const path4 = appPath('errors', String(errorId), 'fix', 'apply-result');
                const body = JSON.stringify(applyPayload);
                const signedHeaders4 = await signRequest('POST', path4, body, { 'Content-Type': 'application/json' });
                const endpoint4 = buildApiEndpoint(path4);
                const r4 = await fetch(endpoint4, { method: 'POST', headers: signedHeaders4, body });
                await reportApplyResultResponse('', errorId, r4);
            });
        } catch (e) {
            if (e && e.message === 'LOCK_TIMEOUT') {
                console.error(
                    'Workflow lock wait timed out - another workflow holds the lock; reporting restart_in_progress',
                );
                await postApplyResultRestartInProgress(errorId);
                return;
            }
            throw e;
        }
        const delaySec = parseFloat(process.env.PATCHERLY_POST_APPLY_TEST_DELAY_SEC || '0');
        if (
            delaySec > 0
            && postApplyResult
            && postApplyResult.ran
            && !postApplyResult.dry_run
        ) {
            await new Promise((r) => setTimeout(r, delaySec * 1000));
        }

        // Run tests and report results (required when advanced_agent_testing entitlement is enabled)
        await runTestsAndReport(errorId, applyResult.success);

    } catch (error) {
        console.error('Error communicating with central server:', error);
    }
}

function resolvePatchText(fix) {
    if (typeof fix !== 'string') {
        return String(fix);
    }
    try {
        const fixJson = JSON.parse(fix);
        if (fixJson && typeof fixJson === 'object') {
            const p = fixJson.patch || fixJson.fix;
            if (typeof p === 'string' && p.trim()) {
                return p;
            }
        }
    } catch (e) {
        // Not JSON: use raw string
    }
    return fix;
}

function extractFilesFromFix(fix) {
    /**
     * Extract file paths from fix content.
     * Handles unified diff format, JSON with patch field, etc.
     * Returns [] when nothing is found (caller refuses apply - never defaults
     * to the monitored log file; WP parity).
     */
    const files = [];
    
    // Try to parse as JSON
    try {
        const fixJson = JSON.parse(fix);
        if (typeof fixJson === 'object') {
            const patchContent = fixJson.patch || fixJson.fix;
            if (patchContent) fix = patchContent;
            const filesAffected = fixJson.files_affected || [];
            if (filesAffected.length) files.push(...filesAffected);
        }
    } catch (e) {
        // Not JSON, continue with text parsing
    }
    
    // Parse unified diff format
    const lines = fix.split('\n');
    for (const line of lines) {
        if (line.startsWith('+++ ') || line.startsWith('--- ')) {
            let filePath = line.substring(4).trim();
            if (filePath.startsWith('a/') || filePath.startsWith('b/')) {
                filePath = filePath.substring(2);
            }
            if (filePath && filePath !== '/dev/null' && !files.includes(filePath)) {
                files.push(filePath);
            }
        }
    }
    
    return files;
}

/**
 * True when candidate equals root or is a real descendant (segment-boundary safe).
 * Mirrors Python `_path_is_within` / patch_applicator.isPathWithinAllowedRoots.
 */
function pathIsWithinRoot(candidatePath, rootPath) {
    try {
        let checkPath = path.resolve(candidatePath);
        let rootReal = path.resolve(rootPath);
        if (fs.existsSync(checkPath)) {
            try {
                checkPath = fs.realpathSync.native(checkPath);
            } catch {
                return false;
            }
        }
        if (fs.existsSync(rootReal)) {
            try {
                rootReal = fs.realpathSync.native(rootReal);
            } catch {
                /* keep resolved root */
            }
        }
        if (checkPath === rootReal) return true;
        return checkPath.startsWith(rootReal + path.sep);
    } catch {
        return false;
    }
}

/**
 * Resolve a patch path to an absolute file under cwd / PATCHERLY_TARGET_ROOTS.
 * Handles cwd basename matching the first path segment (e.g. cwd `/app` +
 * diff `app/Logic.php` → `/app/Logic.php`). Existence-based - not localhost-only.
 * Prefers exact nested paths; does not fall back to bare basename (wrong-file risk).
 * Never returns an existing absolute path that sits outside allowed roots.
 */
function resolvePatchTargetPath(filePath) {
    const normalized = String(filePath || '').replace(/\\/g, '/').trim();
    if (!normalized || normalized === '/dev/null') return normalized;

    const roots = [];
    const configured = process.env.PATCHERLY_TARGET_ROOTS || '';
    for (const root of configured.split(path.delimiter).map((p) => p && p.trim()).filter(Boolean)) {
        const resolved = path.resolve(root);
        if (!roots.includes(resolved)) roots.push(resolved);
    }
    const cwdReal = path.resolve(process.cwd());
    if (!roots.includes(cwdReal)) roots.push(cwdReal);

    const strippedUnder = (root) => {
        const rootBase = path.basename(root);
        if (rootBase && normalized.startsWith(`${rootBase}/`)) {
            return path.join(root, normalized.slice(rootBase.length + 1));
        }
        return null;
    };

    const candidates = [
        normalized,
        path.join(cwdReal, normalized),
        path.join(__dirname, normalized),
        path.join(__dirname, 'src', normalized),
        path.join(__dirname, 'app', normalized),
    ];
    for (const root of roots) {
        candidates.push(path.join(root, normalized));
        const stripped = strippedUnder(root);
        if (stripped) candidates.push(stripped);
    }

    for (const candidate of candidates) {
        try {
            if (candidate && fs.existsSync(candidate)) {
                const resolved = path.resolve(candidate);
                if (roots.some((root) => pathIsWithinRoot(resolved, root))) {
                    return resolved;
                }
            }
        } catch {
            // ignore
        }
    }

    for (const root of roots) {
        const stripped = strippedUnder(root);
        if (stripped) return stripped;
    }
    // Non-existent / escaped absolute - stay under roots (Python parity).
    const underCwd = path.resolve(cwdReal, normalized);
    if (roots.some((root) => pathIsWithinRoot(underCwd, root))) {
        return underCwd;
    }
    return path.join(cwdReal, path.basename(normalized));
}

/**
 * Child env for post-apply steps and connector-run tests.
 * Inherits process env but strips Patcherly OAuth / credential material so a
 * compromised or verbose restart binary cannot read connector auth from env.
 * Customer app secrets (DATABASE_URL, etc.) remain available for restart scripts.
 */
function buildPostApplyChildEnv(baseEnv) {
    const src = baseEnv && typeof baseEnv === 'object' ? baseEnv : process.env;
    const out = { ...src };
    const dropExact = new Set([
        'PATCHERLY_OAUTH_CLIENT_ID',
        'PATCHERLY_OAUTH_CLIENT_SECRET',
        'PATCHERLY_CLIENT_ID',
        'PATCHERLY_CLIENT_SECRET',
        'PATCHERLY_ACCESS_TOKEN',
        'PATCHERLY_REFRESH_TOKEN',
        'PATCHERLY_TOKEN',
        'PATCHERLY_HMAC_SECRET',
        'PATCHERLY_API_KEY',
    ]);
    for (const key of Object.keys(out)) {
        if (dropExact.has(key)) {
            delete out[key];
            continue;
        }
        if (/^PATCHERLY_.*(SECRET|TOKEN|PASSWORD|CREDENTIAL|API_KEY)/i.test(key)) {
            delete out[key];
        }
    }
    return out;
}

async function applyFix(fix, errorId = null, dryRun = false) {
    console.log("Applying fix (dry_run):", dryRun, "preview:", fix.substring(0, 100) + '...');
    
    // Extract + resolve paths first (same root-segment strip as PHP).
    // Empty extract → refuse (WP parity); never default to the monitored log.
    const extracted = extractFilesFromFix(fix);
    if (!extracted.length) {
        return {
            success: false,
            message: 'Fix payload does not reference any files to backup and apply.',
            reason: 'no_files_in_fix',
            backup_metadata: null,
        };
    }
    const filesToBackup = extracted.map((p) => resolvePatchTargetPath(p));

    // Order: parse → canApply preflight → backup → write.
    // Stale / parse fails must not create a pre-apply backup then roll it back.
    let backupMetadata = null;
    try {
        let filePatches;
        try {
            filePatches = patchApplicator.parsePatch(resolvePatchText(fix));
        } catch (error) {
            if (error instanceof PatchParseError) {
                console.warn(`Failed to parse patch (fail closed): ${error.message}`);
                return {
                    success: false,
                    message: `Unsupported patch format: ${error.message}`,
                    reason: 'unsupported_patch_format',
                    backup_metadata: null,
                };
            }
            throw error;
        }

        console.log(`Parsed patch: ${filePatches.length} file(s) to modify`);
        const resolved = [];
        for (const filePatch of filePatches) {
            const filePath = resolvePatchTargetPath(filePatch.filePath);
            if (isPathExcluded(String(filePath))) {
                return {
                    success: false,
                    message: `Refusing to apply patch to excluded path: ${filePath}`,
                    backup_metadata: null,
                };
            }
            const preflight = await patchApplicator.applyPatch(
                filePatch,
                filePath,
                true, // dry-run canApply / already-applied check
                true
            );
            if (!preflight.success) {
                let staleReason = preflight.reason || null;
                if (!staleReason && isSourceStaleCanApplyError(preflight.message || '')) {
                    staleReason = 'source_stale';
                }
                const fail = {
                    success: false,
                    message: `Failed to apply patch to ${filePatch.filePath}: ${preflight.message}`,
                    backup_metadata: null,
                };
                if (staleReason) {
                    fail.reason = staleReason;
                }
                return fail;
            }
            resolved.push({ filePatch, filePath });
        }

        if (dryRun) {
            return {
                success: true,
                message: `Dry-run: Patch would be applied to ${resolved.length} file(s).`,
                backup_metadata: null,
            };
        }

        const backupErrorId = errorId || `manual_${Date.now().toString(36)}`;
        backupMetadata = await backupManager.createBackup(
            backupErrorId,
            filesToBackup,
            true, // compress
            true  // verify
        );
        console.log(`Created backup: ${backupMetadata.backup_dir}`);

        const appliedFiles = [];
        const syntaxErrorsAll = [];
        for (const { filePatch, filePath } of resolved) {
            const result = await patchApplicator.applyPatch(
                filePatch,
                filePath,
                false,
                true
            );
            if (!result.success) {
                let staleReason = result.reason || null;
                if (!staleReason && isSourceStaleCanApplyError(result.message || '')) {
                    staleReason = 'source_stale';
                }
                throw new PatchApplyError(
                    `Failed to apply patch to ${filePatch.filePath}: ${result.message}`,
                    staleReason
                );
            }
            if (result.syntaxErrors && result.syntaxErrors.length > 0) {
                syntaxErrorsAll.push(...result.syntaxErrors.map(err => `${filePatch.filePath}: ${err}`));
            }
            appliedFiles.push(filePath);
            console.log(`Applied patch to ${filePath}: ${result.message}`);
        }

        if (syntaxErrorsAll.length > 0) {
            console.warn(`Syntax errors after patch application: ${syntaxErrorsAll.join('; ')}`);
            if (backupMetadata) {
                await rollbackFromBackup(backupMetadata);
            }
            return {
                success: false,
                message: `Syntax validation failed: ${syntaxErrorsAll.join('; ')}`,
                backup_metadata: backupMetadata
            };
        }

        return {
            success: true,
            message: `Patch applied successfully to ${appliedFiles.length} file(s).`,
            backup_metadata: backupMetadata
        };
    } catch (error) {
        if (error instanceof PatchApplyError) {
            console.error(`Failed to apply patch: ${error.message}`);
            if (backupMetadata) {
                await rollbackFromBackup(backupMetadata);
            }
            const fail = {
                success: false,
                message: error.message,
                backup_metadata: backupMetadata
            };
            let reason = error.reason || null;
            if (!reason && isSourceStaleCanApplyError(error.message || '')) {
                reason = 'source_stale';
            }
            if (reason) {
                fail.reason = reason;
            }
            return fail;
        }
        console.error('Exception during applyFix:', error);
        if (backupMetadata) {
            await rollbackFromBackup(backupMetadata);
        }
        return {
            success: false,
            message: `Exception during fix application: ${error.message}`,
            backup_metadata: backupMetadata,
        };
    }
}

async function rollbackFromBackup(backupMetadata) {
    if (!backupMetadata) {
        console.warn('No backup metadata provided for rollback');
        return false;
    }
    
    try {
        const success = await backupManager.restoreBackup(backupMetadata.backup_dir);
        if (success) {
            console.log(`Rollback from backup successful: ${backupMetadata.backup_dir}`);
        } else {
            console.error(`Rollback from backup failed: ${backupMetadata.backup_dir}`);
        }
        return success;
    } catch (e) {
        console.error(`Exception during rollback from backup: ${e.message}`);
        return false;
    }
}

async function enqueue(payload){
    await queueManager.enqueue(payload);
}

// In-memory de-dupe so we don't try to roll back the same error twice in a
// single agent process run. Reset on restart.
const ROLLED_BACK_SEEN = new Set();

/**
 * Pick up errors that the API has transitioned to `rolling_back` (operator
 * clicked Rollback in the dashboard), restore the affected files from the
 * local pre-apply backup, and report the outcome to
 * `POST /v1/errors/{id}/fix/rollback`. Without this poll, dashboard-
 * initiated rollback would stall server-side.
 */
async function processRollingBackErrors(prefetchedItems) {
    if (!TARGET_ID) return; // nothing to scope by yet

    let items = Array.isArray(prefetchedItems) ? prefetchedItems : null;
    if (items === null) {
        const listPath = namedPaths.named_paths_errors_list;
        const listQuery = `?status=rolling_back&target_id=${encodeURIComponent(TARGET_ID)}&limit=50`;
        try {
            const headers = await signRequest('GET', listPath + listQuery, '');
            const endpoint = buildApiEndpoint(listPath + listQuery);
            const r = await fetch(endpoint, { method: 'GET', headers });
            if (!r.ok) {
                if (![401, 403, 404].includes(r.status)) {
                    console.warn('rolling_back poll returned', r.status);
                }
                return;
            }
            const parsed = await r.json().catch(() => null);
            items = Array.isArray(parsed) ? parsed : [];
        } catch (e) {
            console.warn('rolling_back poll failed (non-fatal):', e && e.message ? e.message : e);
            return;
        }
    }

    for (const item of items) {
        if (!item || typeof item !== 'object') continue;
        const errorId = item.id;
        if (!errorId || ROLLED_BACK_SEEN.has(errorId)) continue;
        ROLLED_BACK_SEEN.add(errorId);

        const backupPath = item.backup_path;
        let success = false;
        let message;
        try {
            if (!backupPath) {
                message = 'No backup_path on error; cannot restore.';
            } else {
                success = !!(await backupManager.restoreBackup(backupPath));
                message = success
                    ? 'Rollback restored files from backup.'
                    : 'Rollback restore failed; backup directory may be missing or tampered with.';
            }
        } catch (restoreErr) {
            console.error(`restoreBackup raised for ${errorId}:`, restoreErr && restoreErr.message ? restoreErr.message : restoreErr);
            message = `Restore raised: ${restoreErr && restoreErr.message ? restoreErr.message : 'unknown error'}`;
        }

        const payload = {
            success: !!success,
            backup_path: backupPath || null,
            message,
        };
        try {
            const apiPath = appPath('errors', String(errorId), 'fix', 'rollback');
            const body = JSON.stringify(payload);
            const headers = await signRequest('POST', apiPath, body, { 'Content-Type': 'application/json' });
            const endpoint = buildApiEndpoint(apiPath);
            const r = await fetch(endpoint, { method: 'POST', headers, body });
            if (!r.ok) {
                console.warn(`rollback report for ${errorId} returned ${r.status}`);
                ROLLED_BACK_SEEN.delete(errorId); // allow retry on next tick
            }
        } catch (postErr) {
            console.error(`rollback report POST failed for ${errorId}:`, postErr && postErr.message ? postErr.message : postErr);
            ROLLED_BACK_SEEN.delete(errorId);
        }
    }
}

const APPROVED_APPLY_IN_FLIGHT = new Set();

/**
 * Pick up dashboard-approved fixes (status approved/applying) and apply them.
 * Pass ``prefetchedItems`` to skip a second list GET (lifecycle poll).
 */
async function processApprovedFixes(prefetchedItems) {
    if (!TARGET_ID || isProtectionModeStandby()) return;

    let items = Array.isArray(prefetchedItems) ? prefetchedItems : null;
    if (items === null) {
        const listPath = namedPaths.named_paths_errors_list;
        const listQuery = `?status=${encodeURIComponent('approved,applying')}&target_id=${encodeURIComponent(TARGET_ID)}&limit=50`;
        try {
            const headers = await signRequest('GET', listPath + listQuery, '');
            const endpoint = buildApiEndpoint(listPath + listQuery);
            const r = await fetch(endpoint, { method: 'GET', headers });
            if (!r.ok) return;
            const parsed = await r.json().catch(() => null);
            items = Array.isArray(parsed) ? parsed : [];
        } catch (e) {
            console.warn('approved/applying poll failed (non-fatal):', e && e.message ? e.message : e);
            return;
        }
    }

    for (const item of items) {
        if (!item || typeof item !== 'object') continue;
        const errorId = item.id;
        if (!errorId || APPROVED_APPLY_IN_FLIGHT.has(errorId)) continue;
        APPROVED_APPLY_IN_FLIGHT.add(errorId);
        try {
            await applyApprovedError(errorId);
        } finally {
            APPROVED_APPLY_IN_FLIGHT.delete(errorId);
        }
    }
}

/**
 * One GET for approved+applying+rolling_back every 30s (aligned with PHP/Python).
 */
async function processApplyLifecyclePoll() {
    if (!TARGET_ID) return;
    const listPath = namedPaths.named_paths_errors_list;
    const listQuery = `?status=${encodeURIComponent('approved,applying,rolling_back')}&target_id=${encodeURIComponent(TARGET_ID)}&limit=50`;
    let items = [];
    try {
        const headers = await signRequest('GET', listPath + listQuery, '');
        const endpoint = buildApiEndpoint(listPath + listQuery);
        const r = await fetch(endpoint, { method: 'GET', headers });
        if (r.status === 401 && (await r.text()).includes('site_disabled')) {
            authProvider.holdCurrentToken();
            console.warn('This site is disabled in Patcherly. Checking again in an hour.');
            return;
        }
        if (!r.ok) return;
        const parsed = await r.json().catch(() => null);
        items = Array.isArray(parsed) ? parsed : [];
    } catch (e) {
        if (e && e.onHold) return;
        console.warn('apply lifecycle poll failed (non-fatal):', e && e.message ? e.message : e);
        return;
    }
    const approved = [];
    const rolling = [];
    for (const item of items) {
        if (!item || typeof item !== 'object') continue;
        const st = String(item.status || '');
        if (st === 'rolling_back') rolling.push(item);
        else if (st === 'approved' || st === 'applying') approved.push(item);
    }
    if (!isProtectionModeStandby()) {
        await processApprovedFixes(approved);
    }
    await processRollingBackErrors(rolling);
}

async function applyApprovedError(errorId) {
    const path3 = appPath('errors', String(errorId), 'fix');
    const signedHeaders3 = await signRequest('GET', path3, '', { 'Content-Type': 'application/json' });
    const endpoint3 = buildApiEndpoint(path3);
    const r3 = await fetch(endpoint3, { headers: signedHeaders3 });
    if (handleProtectionModeHttp(r3.status, await r3.clone().text())) return;
    if (!r3.ok) return;

    const responseBody = await r3.text();
    const responseSignature = r3.headers.get('X-Patcherly-Signature');
    const responseTimestamp = r3.headers.get('X-Patcherly-Timestamp');
    if (!verifyResponseHmac('GET', path3, responseBody, responseSignature, responseTimestamp)) {
        console.error(`HMAC verification failed for approved fix ${errorId}`);
        return;
    }
    const result = JSON.parse(responseBody);
    if (result && result.suspicious === true) {
        await postRefusedApplyResult(errorId, SUSPICIOUS_REFUSAL_MSG, 'suspicious patch');
        return;
    }
    if (!result || !(typeof result.fix === 'string' && result.fix.trim())) {
        const emptyPayload = {
            success: false,
            fix_path: LOG_FILE,
            message: 'empty_fix',
        };
        try {
            const path4 = appPath('errors', String(errorId), 'fix', 'apply-result');
            const body = JSON.stringify(emptyPayload);
            const signedHeaders4 = await signRequest('POST', path4, body, { 'Content-Type': 'application/json' });
            const endpoint4 = buildApiEndpoint(path4);
            const r4 = await fetch(endpoint4, { method: 'POST', headers: signedHeaders4, body });
            await reportApplyResultResponse('empty_fix', errorId, r4);
        } catch (e) {
            console.warn('apply-result (empty_fix) failed:', e.message || e);
        }
        return;
    }

    // Fail-closed: missing/non-bool dry_run on /fix → treat as preview-only.
    const targetDryRun = result && typeof result.dry_run === 'boolean' ? result.dry_run : true;
    let postApplyResult = null;
    try {
        await withApplyRestartLock(async () => {
            const applyResult = await applyFix(result.fix, errorId, targetDryRun);
            if (applyResult.success && !targetDryRun) {
                postApplyResult = await maybeRunPostApply(errorId, result);
            }
            const applyPayload = {
                success: applyResult.success,
                fix_path: LOG_FILE,
                message: applyResult.message,
            };
            if (applyResult.reason) applyPayload.reason = applyResult.reason;
            if (targetDryRun) applyPayload.dry_run = true;
            if (applyResult.backup_metadata) {
                applyPayload.backup_path = applyResult.backup_metadata.backup_dir;
            }
            const filesAffApproved =
                (applyResult.backup_metadata && Array.isArray(applyResult.backup_metadata.files)
                    ? applyResult.backup_metadata.files
                    : null)
                || extractFilesFromFix(result.fix);
            if (filesAffApproved && filesAffApproved.length) {
                applyPayload.files_affected = filesAffApproved;
            }
            if (postApplyResult != null) applyPayload.post_apply = postApplyResult;
            const path4 = appPath('errors', String(errorId), 'fix', 'apply-result');
            const body = JSON.stringify(applyPayload);
            const signedHeaders4 = await signRequest('POST', path4, body, { 'Content-Type': 'application/json' });
            const endpoint4 = buildApiEndpoint(path4);
            const r4 = await fetch(endpoint4, { method: 'POST', headers: signedHeaders4, body });
            await reportApplyResultResponse('', errorId, r4);
            // Pro / advanced_agent_testing keeps status=applying until test/results;
            // same as the auto-analysis apply path.
            const delaySec = parseFloat(process.env.PATCHERLY_POST_APPLY_TEST_DELAY_SEC || '0');
            if (
                delaySec > 0
                && postApplyResult
                && postApplyResult.ran
                && !postApplyResult.dry_run
            ) {
                await new Promise((r) => setTimeout(r, delaySec * 1000));
            }
            await runTestsAndReport(errorId, applyResult.success);
        });
    } catch (e) {
        if (e && e.message === 'LOCK_TIMEOUT') {
            await postApplyResultRestartInProgress(errorId);
            return;
        }
        throw e;
    }
}

async function discoverApiUrl() {
    /**Discover API URL from public config endpoint (skipped when SERVER_URL / PATCHERLY_API_BASE is set).*/
    if (!CENTRAL_SERVER_URL) {
        CENTRAL_SERVER_URL = DEFAULT_API_URL;
        return CENTRAL_SERVER_URL;
    }
    if (isExplicitApiBaseConfigured()) {
        return CENTRAL_SERVER_URL;
    }
    
    try {
        // Use AbortController for timeout (Node.js 18+)
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 5000);
        const endpoint = buildApiEndpoint(namedPaths.named_paths_public_config);
        const response = await fetch(endpoint, { signal: controller.signal });
        clearTimeout(timeoutId);
        if (response.ok) {
            const data = await response.json();
            const discoveredUrl = data.api_base_url;
            if (discoveredUrl) {
                CENTRAL_SERVER_URL = discoveredUrl.replace(/\/$/, '');
                console.log(`Discovered API URL: ${CENTRAL_SERVER_URL}`);
                return CENTRAL_SERVER_URL;
            }
        }
    } catch (err) {
        console.debug(`API URL discovery failed (using current): ${err.message}`);
    }
    
    return CENTRAL_SERVER_URL;
}

function verifyResponseHmac(method, urlPath, body, signature, timestamp) {
    if (!signature || !timestamp) {
        console.error('Response HMAC missing - patch rejected');
        return false;
    }
    // Load the HMAC secret from the OAuth credential bundle (same key used for outbound signing).
    let secret;
    try {
        const store = new CredentialStore();
        const creds = store.load();
        secret = creds && creds.hmac_secret;
    } catch (e) {
        console.error('Failed to load credentials for response HMAC verification:', e.message);
    }
    if (!secret) {
        console.error('No HMAC secret in credential bundle - patch rejected');
        return false;
    }
    // Verify timestamp (5 minute window)
    try {
        const ts = parseInt(timestamp, 10);
        const now = Math.floor(Date.now() / 1000);
        if (Math.abs(now - ts) > 300) {
            console.error(`Stale response timestamp: ${Math.abs(now - ts)} seconds old - patch rejected`);
            return false;
        }
    } catch (e) {
        console.error('Invalid response timestamp format');
        return false;
    }
    const bodyStr = body || '';
    const canonical = (method.toUpperCase() + '\n' + urlPath + '\n' + timestamp + '\n') + bodyStr;
    const expected = crypto.createHmac('sha256', secret)
        .update(Buffer.from(canonical, 'utf8'))
        .digest('hex');
    if (!crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signature, 'hex'))) {
        console.error('Response HMAC signature mismatch - patch rejected');
        return false;
    }
    return true;
}

/**
 * Phase-4 (v1.46) request signer: OAuth Bearer + HMAC via auth_provider.
 *
 * Adds Authorization Bearer + X-Patcherly-Timestamp + X-Patcherly-Signature.
 * Auto-refreshes the access token when within 30s of expiry.
 * Throws when credentials are absent (no `patcherly login`) or refresh fails - * callers must propagate the error; never fall back to unsigned requests.
 */
async function signRequest(method, urlPath, body, headers = {}) {
    return authProvider.getAuthHeaders(method, urlPath, body, headers);
}

async function drainQueue(){
    if (isProtectionModeStandby()) {
        return;
    }
    await queueManager.drainQueue(async (payload) => {
            const body = JSON.stringify(payload);
            const signedHeaders = await signRequest('POST', namedPaths.named_paths_errors_ingest, body, { 'Content-Type': 'application/json' });
            const endpoint = buildApiEndpoint(namedPaths.named_paths_errors_ingest);
            const r = await fetch(endpoint, { method: 'POST', headers: signedHeaders, body });

        if (handleProtectionModeHttp(r.status, await r.clone().text())) {
            return 'server_error';
        }
        
        return classifyIngestStatus(r.status);
    });
}

if (require.main === module) {
    // Wait for `patcherly login` instead of exit(1). Demo stacks use `node --watch`,
    // which does NOT restart the child after a boot exit: CLI pairing then updates
    // Targets (context upload) while this process stays dead and never tails logs.
    {
        const waitMs = Math.max(
            1000,
            parseInt(process.env.PATCHERLY_CREDENTIAL_WAIT_MS || '5000', 10) || 5000,
        );
        let announced = false;
        const _sleep = (ms) => {
            try {
                Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
            } catch {
                const end = Date.now() + ms;
                while (Date.now() < end) { /* spin */ }
            }
        };
        for (;;) {
            try {
                const _bootCreds = new CredentialStore().load();
                if (_bootCreds && _bootCreds.access_token) break;
            } catch (e) {
                if (!announced) {
                    process.stderr.write(
                        `[patcherly] Waiting for OAuth credentials (${e.message}). Run \`patcherly login\`...\n`,
                    );
                    announced = true;
                }
            }
            if (!announced) {
                process.stderr.write(
                    '[patcherly] Waiting for OAuth credentials. Run `patcherly login`...\n',
                );
                announced = true;
            }
            _sleep(waitMs);
        }
    }

    const args = process.argv.slice(2);
    const approvePortIdx = args.indexOf('--approvals-port');
    let approvalsPort = 8082;
    if (approvePortIdx !== -1 && args[approvePortIdx+1]) approvalsPort = parseInt(args[approvePortIdx+1], 10) || 8082;
    // Optional minimal local approvals UI
    try {
        const express = require('express');
        const app = express();
        // Capture raw body so inbound HMAC matches the exact bytes the caller signed.
        app.use(express.json({
            verify: (req, _res, buf) => {
                req.rawBody = buf ? buf.toString('utf8') : '';
            },
        }));

        /**
         * Localhost binding is the first line of defence (see app.listen below).
         * Second line: Bearer + HMAC (same newline canonical as outbound API calls).
         * Bearer alone is not enough.
         */
        function requireBearerAndHmac(req, res) {
            let creds;
            try {
                const store = new CredentialStore();
                creds = store.load();
            } catch (e) {
                res.status(503).json({ success: false, error: 'Service unavailable: credential store error' });
                return false;
            }
            if (!creds || !creds.access_token) {
                res.status(503).json({ success: false, error: 'Service unavailable: connector not authenticated (run patcherly login)' });
                return false;
            }
            const authHeader = req.headers['authorization'] || '';
            const expectedBearer = `Bearer ${creds.access_token}`;
            const a = Buffer.from(String(authHeader), 'utf8');
            const b = Buffer.from(expectedBearer, 'utf8');
            if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
                res.status(401).json({ success: false, error: 'Unauthorized: Invalid or missing Authorization header' });
                return false;
            }
            const hmacSecret = creds.hmac_secret || '';
            if (!hmacSecret) {
                res.status(401).json({ success: false, error: 'Unauthorized: HMAC secret not available' });
                return false;
            }
            const signature = req.headers['x-patcherly-signature'] || '';
            const timestamp = req.headers['x-patcherly-timestamp'] || '';
            if (!signature || !timestamp) {
                res.status(401).json({ success: false, error: 'Unauthorized: missing signature headers' });
                return false;
            }
            const ts = Number(timestamp);
            if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) {
                res.status(401).json({ success: false, error: 'Unauthorized: timestamp expired' });
                return false;
            }
            const method = String(req.method || 'GET').toUpperCase();
            const path = req.path || '';
            const body = typeof req.rawBody === 'string' ? req.rawBody : '';
            const canonical = `${method}\n${path}\n${timestamp}\n${body}`;
            const expected = crypto.createHmac('sha256', hmacSecret).update(canonical, 'utf8').digest('hex');
            try {
                const ea = Buffer.from(expected, 'utf8');
                const eb = Buffer.from(String(signature), 'utf8');
                if (ea.length !== eb.length || !crypto.timingSafeEqual(ea, eb)) {
                    res.status(401).json({ success: false, error: 'Unauthorized: invalid signature' });
                    return false;
                }
            } catch (_) {
                res.status(401).json({ success: false, error: 'Unauthorized: invalid signature' });
                return false;
            }
            return true;
        }

        app.get('/local-approvals', async (req, res) => {
            if (!requireBearerAndHmac(req, res)) return;
            try {
                const listQuery = '?status=awaiting_approval';
                const headers = await signRequest('GET', namedPaths.named_paths_errors_list + listQuery, '');
                const endpoint = buildApiEndpoint(namedPaths.named_paths_errors_list + listQuery);
                const r = await fetch(endpoint, { headers });
                const j = await r.json();
                res.json(Array.isArray(j) ? j : []);
            } catch(e) { res.status(500).json({ error: String(e) }); }
        });
        app.post('/local-approvals/:id/approve', async (req, res) => {
            if (!requireBearerAndHmac(req, res)) return;
            const id = req.params.id;
            if (typeof id !== 'string' || !APPROVAL_ID_RE.test(id)) {
                return res.status(400).json({ error: 'error_id must match ^[A-Za-z0-9_-]{1,128}$' });
            }
            try {
                const approvePath = appPath('errors', encodeURIComponent(id), 'approve') + '?approve_intent=manual';
                const headers = await signRequest('POST', approvePath, '');
                const endpoint = buildApiEndpoint(approvePath);
                const r = await fetch(endpoint, { method: 'POST', headers });
                res.status(r.status).json(await r.json().catch(() => ({})));
            } catch(e) { res.status(500).json({ error: String(e) }); }
        });
        app.post('/local-approvals/:id/reject-patch', async (req, res) => {
            if (!requireBearerAndHmac(req, res)) return;
            const id = req.params.id;
            if (typeof id !== 'string' || !APPROVAL_ID_RE.test(id)) {
                return res.status(400).json({ error: 'error_id must match ^[A-Za-z0-9_-]{1,128}$' });
            }
            const resolution = req.body && req.body.resolution;
            const allowed = ['manual_suggestion', 'manual_own', 'not_needed', 'patch_wrong', 'analysis_wrong', 'both_wrong'];
            if (!allowed.includes(resolution)) {
                return res.status(400).json({ error: 'resolution required: manual_suggestion, manual_own, not_needed, patch_wrong, analysis_wrong, or both_wrong' });
            }
            try {
                const body = JSON.stringify({ resolution, comment: req.body.comment });
                const rejectPath = appPath('errors', encodeURIComponent(id), 'reject-patch');
                const headers = await signRequest('POST', rejectPath, body);
                headers['Content-Type'] = 'application/json';
                const endpoint = buildApiEndpoint(rejectPath);
                const r = await fetch(endpoint, { method: 'POST', headers, body });
                res.status(r.status).json(await r.json().catch(() => ({})));
            } catch(e) { res.status(500).json({ error: String(e) }); }
        });
        // Bind 127.0.0.1 explicitly (Express defaults to 0.0.0.0 like the raw http server);
        // same reasoning as startApiServer() above.
        app.listen(approvalsPort, '127.0.0.1', () => console.log(`Local approvals UI on http://127.0.0.1:${approvalsPort}`));
    }catch(_){ /* express not available */ }

    // Try to discover API URL (non-blocking, uses current/default if fails)
    discoverApiUrl().catch(() => {});
    
    // Load or discover tenant/target IDs, then fetch server log paths, then start monitoring
    loadOrDiscoverIds(() => {
        // Fetch server-provided log paths (dashboard-configured) and use as primary
        fetchLogPathsFromServer(() => {
            reportDiscoveredLogPaths(() => {
                collectAndUploadContext({ force: true }).catch(() => {});
                monitorLogs();
            });
        });
    });
    
    // Check if --api flag is provided
    const isApiMode = process.argv.includes('--api');
    
    if (isApiMode) {
        // Start API server mode (for file content retrieval)
        startApiServer();
    }
    setInterval(()=>{ drainQueue().catch(()=>{}); }, 10000);

    // Exclude paths + log_readiness_pending — do not wait for first ingest.
    updateExcludePaths().catch(() => {});
    setInterval(() => { updateExcludePaths().catch(() => {}); }, 60 * 1000);

    // Approve + rolling_back discovery — one combined list GET every 30s
    // (aligned with PHP/Python; do not tighten or the spans/API load cliffs again).
    const APPLY_LIFECYCLE_POLL_MS = Math.max(
        30 * 1000,
        parseInt(process.env.PATCHERLY_APPLY_POLL_INTERVAL_MS || '30000', 10) || 30000,
    );
    setInterval(()=>{ processApplyLifecyclePoll().catch(()=>{}); }, APPLY_LIFECYCLE_POLL_MS);

    // Periodically retry ID discovery (every 5 minutes) to ensure we stay in sync
    setInterval(()=>{
        loadOrDiscoverIds(() => {
            if (TENANT_ID && TARGET_ID) {
                fetchLogPathsFromServer(() => {});
                reportDiscoveredLogPaths(() => {});
            }
        });
    }, 5 * 60 * 1000);

    // Aggressively retry ID discovery if IDs are missing (every 30 seconds)
    // This ensures we connect as soon as the API comes back up
    setInterval(()=>{
        if (!TENANT_ID || !TARGET_ID) {
            loadOrDiscoverIds(() => {});
        }
    }, 30 * 1000);
    
    console.log(`Node.js agent is running${isApiMode ? ' with API server' : ''}...`);
}

module.exports = {
    monitorLogs,
    processError,
    applyFix,
    rollbackFromBackup,
    processRollingBackErrors,
    processApprovedFixes,
    processApplyLifecyclePoll,
    /** Sync file-backed path in `loadOrDiscoverIds` is used by connector tests to populate `TARGET_ID`. */
    loadOrDiscoverIds,
    /** Exposed for connector tests (local_approvals_security.test.js) to lock the contract. */
    APPROVAL_ID_RE,
    /** Exposed so apply_result_409.test.js can lock the connector-side 409 contract. */
    reportApplyResultResponse,
    /** Exposed so post_apply_steps.test.js can lock the shell-token denylist + tokeniser. */
    runPostApplySteps,
    tokenizePostApplyCommand,
    POST_APPLY_DENYLIST_TOKENS,
    POST_APPLY_ALLOWED_BINARIES_FLOOR,
    resolvePostApplyAllowedBinaries,
    /** Exposed so connector log-path tests can lock the v1.47 / v2.0.0 validator contract. */
    validateLogPath,
    isSiteRootBasename,
    /** Prefer DEMO_LOG_PATH / first readable path (parity with PHP + Python agents). */
    pickPrimaryLogPath,
    /** Size-poll + fs.watch log tail (poll required on Docker Desktop bind mounts). */
    consumeNewLogBytes,
    /** Exposed so extract_file_path.test.js can lock multi-language path extraction for exclude_paths. */
    extractFilePath,
    /** Exposed so resolve_patch_target_path.test.js can lock nested vs basename resolution. */
    resolvePatchTargetPath,
    pathIsWithinRoot,
    buildPostApplyChildEnv,
    /** Exposed so post-apply npm test never runs against the connector package (demo cd /connector). */
    resolveCustomerAppRootForTests,
    packageJsonHasTestScript,
    /** Hard timeout for customer npm test (clears applying/Verifying on hang). */
    npmTestTimeoutMs,
    runNpmTestWithHardTimeout,
};
