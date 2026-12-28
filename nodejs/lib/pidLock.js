/**
 * Lock files that survive a crash.
 *
 * The lock holds the owner's PID. A lock left behind by a dead process (or by an earlier
 * container run that had our PID) is taken over instead of blocking the agent for good.
 */

const fs = require('fs/promises');

/** An empty lock file is mid-creation for a moment; after this it is leftover. */
const EMPTY_LOCK_STALE_MS = 60 * 1000;

const heldHere = new Set();

function processIsAlive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    } catch (error) {
        return error.code === 'EPERM';
    }
}

async function isStale(lockPath) {
    try {
        const pid = parseInt(await fs.readFile(lockPath, 'utf8'), 10);
        if (pid === process.pid) return !heldHere.has(lockPath);
        if (pid > 0) return !processIsAlive(pid);
        return Date.now() - (await fs.stat(lockPath)).mtimeMs > EMPTY_LOCK_STALE_MS;
    } catch (error) {
        return error.code === 'ENOENT'; // released meanwhile: try again
    }
}

/** @returns {Promise<boolean>} false when another live process holds the lock */
async function acquireLock(lockPath) {
    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            await fs.writeFile(lockPath, `${process.pid}\n`, { flag: 'wx' });
            heldHere.add(lockPath);
            return true;
        } catch (error) {
            if (error.code !== 'EEXIST') throw error;
            if (attempt > 0 || !(await isStale(lockPath))) return false;
            await fs.rm(lockPath, { force: true });
        }
    }
    return false;
}

/** Removes the lock only when this process took it. */
async function releaseLock(lockPath) {
    if (heldHere.delete(lockPath)) {
        // What was done under the lock stands; a leftover with our PID is taken over next time.
        await fs.rm(lockPath, { force: true }).catch((error) => {
            console.warn(`Could not remove ${lockPath}: ${error.message}`);
        });
    }
}

module.exports = { acquireLock, releaseLock };
