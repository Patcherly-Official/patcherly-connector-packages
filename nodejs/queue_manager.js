/**
 * Queue Manager for Node.js Agent
 * Handles robust queue operations with file locking, corruption handling, and retry logic.
 */

const fs = require('fs').promises;
const fsSync = require('fs');
const path = require('path');
const { randomUUID } = require('crypto');

const { acquireLock, releaseLock } = require('./lib/pidLock.js');

const MAX_QUEUE_SIZE = 1000;
/** Tries to get the lock, 100 ms apart. */
const LOCK_TRIES = 50;
/** Longest wait between two tries of the same item. */
const MAX_RETRY_WAIT_SECONDS = 300;
/** A report that could not be delivered for this long goes to the dead letter queue. */
const GIVE_UP_AFTER_SECONDS = 3 * 24 * 3600;
/** Besides every 5xx: the API asks us to come back later (or to renew the token first). */
const RETRY_STATUSES = new Set([401, 408, 423, 425, 429]);

/** Queue outcome for an ingest response status. */
function classifyIngestStatus(status) {
    if (status >= 200 && status < 300) return 'success';
    if (status === 409) return 'duplicate';
    if (status >= 500 || RETRY_STATUSES.has(status)) return 'server_error';
    return 'client_error';
}

/** Payload for the next try, or null when it is time to give up. */
function scheduleRetry(payload, now) {
    const firstFailedAt = payload._first_failed_at || now;
    if (now - firstFailedAt >= GIVE_UP_AFTER_SECONDS) return null;
    const retries = payload._retry_count || 0;
    return {
        ...payload,
        _first_failed_at: firstFailedAt,
        _retry_count: retries + 1,
        _next_retry_at: now + Math.min(MAX_RETRY_WAIT_SECONDS, 2 ** Math.min(retries, 20)),
    };
}

class QueueManager {
    constructor(queuePath) {
        const resolvedQueuePath = path.resolve(queuePath);
        const configuredRoots = process.env.PATCHERLY_TARGET_ROOTS || '';
        const envRoots = configuredRoots
            .split(path.delimiter)
            .map((p) => p && p.trim())
            .filter(Boolean)
            .map((p) => path.resolve(p));
        this.allowedRoots = Array.from(new Set([path.resolve(process.cwd()), ...envRoots]));
        if (!this.isPathWithinAllowedRoots(resolvedQueuePath)) {
            throw new Error(`Queue path is outside allowed roots: ${resolvedQueuePath}`);
        }
        this.queuePath = resolvedQueuePath;
        this.lockPath = `${resolvedQueuePath}.lock`;
        this.dlqPath = `${resolvedQueuePath.replace(/\.jsonl$/, '')}.dlq.jsonl`;
    }

    isPathWithinAllowedRoots(candidatePath) {
        const resolved = path.resolve(candidatePath);
        return this.allowedRoots.some((root) => {
            if (resolved === root) return true;
            return resolved.startsWith(root + path.sep);
        });
    }

    /** Hold the queue file for `fn`. Never during network calls: they can take minutes. */
    async withLock(fn) {
        for (let tries = 0; !(await acquireLock(this.lockPath)); tries++) {
            if (tries >= LOCK_TRIES) throw new Error('queue lock is held by another process');
            await new Promise((resolve) => setTimeout(resolve, 100));
        }
        try {
            return await fn();
        } finally {
            await releaseLock(this.lockPath);
        }
    }

    async readLines() {
        try {
            return (await fs.readFile(this.queuePath, 'utf-8')).split('\n').filter((line) => line.trim());
        } catch (error) {
            if (error.code === 'ENOENT') return [];
            throw error;
        }
    }

    /** Replace the queue file in one step, so that a crash never leaves half of it. */
    async writeLines(lines) {
        if (!lines.length) {
            await fs.rm(this.queuePath, { force: true });
            return;
        }
        const tempPath = `${this.queuePath}.tmp`;
        await fs.writeFile(tempPath, lines.join('\n') + '\n', { encoding: 'utf-8', mode: 0o600 });
        await fs.rename(tempPath, this.queuePath);
    }

    /** Add an ingest payload to the queue; the oldest entries make room when it is full. */
    async enqueue(payload) {
        if (!payload.idempotency_key) {
            payload = { ...payload, idempotency_key: randomUUID() };
        }
        const line = JSON.stringify(payload);
        try {
            await this.withLock(async () => {
                const lines = [...(await this.readLines()), line];
                const evicted = lines.slice(0, -MAX_QUEUE_SIZE);
                if (evicted.length) {
                    await this.moveToDLQ(evicted.join('\n'));
                    console.warn(`Queue full, moved ${evicted.length} entries to dead letter queue`);
                }
                await this.writeLines(lines.slice(-MAX_QUEUE_SIZE));
            });
        } catch (error) {
            console.error(`Failed writing queue file, moving to dead letter queue: ${error.message}`);
            await this.moveToDLQ(line);
        }
    }

    /**
     * Send the queued items that are due, with exponential backoff between tries.
     * `processItem` returns true / 'success', 'duplicate', 'server_error' (retry) or 'client_error'.
     */
    async drainQueue(processItem) {
        if (this.draining || !fsSync.existsSync(this.queuePath)) {
            return;
        }
        this.draining = true;
        try {
            const lines = await this.withLock(() => this.readLines());
            // What becomes of each line that was tried: the line for the next try, or null.
            const tried = new Map();
            const now = Date.now() / 1000; // Unix timestamp
            for (const line of lines) {
                let payload;
                try {
                    payload = JSON.parse(line);
                    if ((payload._next_retry_at || 0) > now) continue;
                } catch {
                    console.warn('Skipping corrupted queue line');
                    tried.set(line, null);
                    continue;
                }
                let result;
                try {
                    result = await processItem(payload);
                } catch (error) {
                    console.warn(`Error draining queue item: ${error.message}, will retry`);
                    result = 'server_error';
                }
                const retry = result === 'server_error' ? scheduleRetry(payload, now) : null;
                tried.set(line, retry && JSON.stringify(retry));
                if (!retry && result !== true && result !== 'success' && result !== 'duplicate') {
                    console.warn('Queue item cannot be delivered, moving to dead letter queue');
                    await this.moveToDLQ(line);
                }
            }
            if (tried.size) {
                await this.withLock(async () => {
                    // Read again: errors may have been queued meanwhile.
                    const kept = (await this.readLines()).map((line) => (tried.has(line) ? tried.get(line) : line));
                    await this.writeLines(kept.filter(Boolean));
                });
            }
        } catch (error) {
            console.error(`Error during queue drain: ${error.message}`);
        } finally {
            this.draining = false;
        }
    }

    async moveToDLQ(data) {
        try {
            await fs.appendFile(this.dlqPath, data + '\n', 'utf-8');
        } catch (error) {
            console.error(`Cannot write to dead letter queue: ${error.message}`);
        }
    }
}

module.exports = { QueueManager, classifyIngestStatus };

