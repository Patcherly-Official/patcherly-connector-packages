/**
 * Queue Manager for Node.js Agent
 * Handles robust queue operations with file locking, corruption handling, and retry logic.
 */

const fs = require('fs').promises;
const fsSync = require('fs');
const path = require('path');

const { acquireLock, releaseLock } = require('./lib/pidLock.js');

const MAX_QUEUE_SIZE = 1000;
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

    async enqueue(payload) {
        if (!payload.idempotency_key) {
            const { randomUUID } = require('crypto');
            payload = { ...payload, idempotency_key: randomUUID() };
        }
        try {
            // Try to acquire lock
            let lockAcquired = await acquireLock(this.lockPath);
            let retries = 0;
            while (!lockAcquired && retries < 10) {
                await new Promise(resolve => setTimeout(resolve, 100));
                lockAcquired = await acquireLock(this.lockPath);
                retries++;
            }

            if (!lockAcquired) {
                console.warn('Queue lock held, appending without lock (may cause issues)');
                // Fallback: append without lock (less safe)
                try {
                    await fs.appendFile(this.queuePath, JSON.stringify(payload) + '\n');
                } catch (error) {
                    if (error.code === 'ENOSPC' || error.message.includes('disk full')) {
                        console.error('Disk full, moving to dead letter queue');
                        await this.moveToDLQ(JSON.stringify(payload));
                    } else {
                        throw error;
                    }
                }
                return;
            }

            try {
                // Read existing queue
                let queueLines = [];
                try {
                    const content = await fs.readFile(this.queuePath, 'utf-8');
                    queueLines = content.split('\n').filter(line => line.trim());
                } catch (error) {
                    if (error.code === 'ENOENT') {
                        // File doesn't exist, that's OK
                    } else {
                        console.warn(`Queue file corruption detected, attempting recovery: ${error.message}`);
                        // Try to recover valid JSON lines
                        try {
                            const content = await fs.readFile(this.queuePath, 'utf-8');
                            for (const line of content.split('\n')) {
                                const trimmed = line.trim();
                                if (trimmed) {
                                    try {
                                        JSON.parse(trimmed); // Validate JSON
                                        queueLines.push(trimmed);
                                    } catch (e) {
                                        // Skip corrupted lines
                                    }
                                }
                            }
                        } catch (e) {
                            // Cannot recover
                        }
                    }
                }

                // Check queue size limit
                if (queueLines.length >= MAX_QUEUE_SIZE) {
                    // Evict oldest entries
                    const evicted = queueLines.slice(0, queueLines.length - MAX_QUEUE_SIZE + 1);
                    queueLines = queueLines.slice(queueLines.length - MAX_QUEUE_SIZE + 1);
                    await this.moveToDLQ(evicted.join('\n') + '\n');
                    console.warn(`Queue full, moved ${evicted.length} entries to dead letter queue`);
                }

                // Append new payload
                queueLines.push(JSON.stringify(payload));

                // Write queue back
                await fs.writeFile(this.queuePath, queueLines.join('\n') + '\n', 'utf-8');

            } finally {
                await releaseLock(this.lockPath);
            }

        } catch (error) {
            await releaseLock(this.lockPath);
            
            if (error.code === 'ENOSPC' || error.message.includes('disk full')) {
                console.error('Disk full, moving to dead letter queue');
                await this.moveToDLQ(JSON.stringify(payload));
            } else {
                console.error(`Failed writing queue file: ${error.message}`);
            }
        }
    }

    async drainQueue(processItem) {
        if (!fsSync.existsSync(this.queuePath)) {
            return;
        }

        const lockAcquired = await acquireLock(this.lockPath);
        if (!lockAcquired) {
            console.debug('Queue lock held, skipping drain cycle');
            return;
        }

        try {
            // Read queue
            let lines = [];
            try {
                const content = await fs.readFile(this.queuePath, 'utf-8');
                lines = content.split('\n').filter(line => line.trim());
            } catch (error) {
                console.warn(`Queue file corruption detected during drain: ${error.message}`);
                // Try to recover valid JSON lines
                try {
                    const content = await fs.readFile(this.queuePath, 'utf-8');
                    for (const line of content.split('\n')) {
                        const trimmed = line.trim();
                        if (trimmed) {
                            try {
                                JSON.parse(trimmed); // Validate JSON
                                lines.push(trimmed);
                            } catch (e) {
                                // Skip corrupted lines
                            }
                        }
                    }
                } catch (e) {
                    console.error('Cannot recover queue file, skipping drain');
                    return;
                }
            }

            if (!lines.length) {
                return;
            }

            const remaining = [];
            const retryLater = [];
            const now = Date.now() / 1000; // Unix timestamp

            for (const line of lines) {
                try {
                    const payload = JSON.parse(line);
                    
                    // Check if it's time to retry
                    const nextRetry = payload._next_retry_at || 0;
                    if (nextRetry > now) {
                        // Not time to retry yet
                        remaining.push(line);
                        continue;
                    }

                    let result;
                    try {
                        result = await processItem(payload);
                    } catch (error) {
                        console.warn(`Error draining queue item: ${error.message}, will retry`);
                        result = 'server_error';
                    }

                    if (result === true || result === 'success' || result === 'duplicate') {
                        continue;
                    }
                    const retry = result === 'server_error' ? scheduleRetry(payload, now) : null;
                    if (retry) {
                        retryLater.push(JSON.stringify(retry));
                    } else {
                        console.warn('Queue item cannot be delivered, moving to dead letter queue');
                        await this.moveToDLQ(line);
                    }

                } catch (error) {
                    // Corrupted line, skip
                    console.warn('Skipping corrupted queue line');
                    continue;
                }
            }

            // Add retry items back
            remaining.push(...retryLater);

            // Write remaining items back
            try {
                if (remaining.length) {
                    await fs.writeFile(this.queuePath, remaining.join('\n') + '\n', 'utf-8');
                } else {
                    // Queue empty, delete file
                    await fs.unlink(this.queuePath);
                }
            } catch (error) {
                console.error(`Failed to write queue file: ${error.message}`);
            }

        } finally {
            await releaseLock(this.lockPath);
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

