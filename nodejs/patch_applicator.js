/**
 * Patch Applicator for Node.js Agent
 * Handles parsing and applying unified diff patches to files.
 */

const fs = require('fs').promises;
const fssync = require('fs');
const path = require('path');
const { acquireLock, releaseLock } = require('./lib/pidLock.js');
const { execFileSync } = require('child_process');

/** Text of a source file. Throws when it is not UTF-8: writing it back would damage its other characters. */
async function readSource(filePath) {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await fs.readFile(filePath));
}

class PatchParseError extends Error {
    constructor(message) {
        super(message);
        this.name = 'PatchParseError';
    }
}

class PatchApplyError extends Error {
    constructor(message, reason = null) {
        super(message);
        this.name = 'PatchApplyError';
        this.reason = reason || null;
    }
}

/**
 * True when canApply failed because live file left the patch pre-image (source drift).
 */
function isSourceStaleCanApplyError(error) {
    const e = typeof error === 'string' ? error : '';
    if (!e) return false;
    return /Context mismatch/i.test(e) || /Hunk starts at line/i.test(e);
}

const WRITE_DENIED_CODES = new Set(['EACCES', 'EPERM', 'EROFS']);

/** The write failed: a problem with the file on the site, not with the patch. */
function notWritableResult(filePath) {
    return {
        success: false,
        message: `The site cannot write to ${filePath}. Check the file's permissions or owner, then retry the fix.`,
        syntaxErrors: null,
        reason: 'file_not_writable',
    };
}

class FileLock {
    /**
     * File locking mechanism using lock files.
     */
    constructor(filePath) {
        this.filePath = filePath;
        this.lockFile = `${filePath}.lock`;
    }

    async acquire() {
        if (!(await acquireLock(this.lockFile))) {
            throw new PatchApplyError(`File is locked: ${this.filePath}`);
        }
        return this;
    }

    async release() {
        await releaseLock(this.lockFile);
    }
}

const lineCore = (line) => line.replace(/[\r\n]+$/, '');

/** True when a line has a letter, digit or underscore, so not only blanks and brackets. */
const hasCode = (segments) => segments.some((seg) => /[A-Za-z0-9_]/.test(seg.text));

class Hunk {
    /**
     * Represents a hunk (block of changes) in a patch.
     * @param {{ type: 'context' | 'removed' | 'added', text: string }[]} segments Diff-body order.
     */
    constructor(origStart, origLen, newStart, newLen, segments) {
        this.origStart = origStart;
        this.origLen = origLen;
        this.newStart = newStart;
        this.newLen = newLen;
        this.segments = segments;
        /** Set by locate(): the file already has this change, so applying skips it. */
        this.alreadyApplied = false;
        const trimmed = (leaveOut) => JSON.stringify(this.lines(leaveOut).map((seg) => seg.text.trim()));
        this.whitespaceOnly = trimmed('added') === trimmed('removed');
    }

    /** Index after the last change. Context from there on is decorative: AI diffs often invent it. */
    trailingStart() {
        let end = this.segments.length;
        while (end > 0 && this.segments[end - 1].type === 'context') {
            end--;
        }
        return end;
    }

    trailing() {
        return this.segments.slice(this.trailingStart());
    }

    /** The code before the change (leave out 'added') or after it (leave out 'removed'). */
    lines(leaveOut) {
        return this.segments.slice(0, this.trailingStart()).filter((seg) => seg.type !== leaveOut);
    }

    /** Indentation, trailing spaces and blank lines may differ, unless they are the change itself. */
    lineMatches(line, seg, exact) {
        const live = lineCore(line);
        const text = lineCore(seg.text);
        if (live === text) {
            return true;
        }
        if (exact || (this.whitespaceOnly && seg.type !== 'context')) {
            return false;
        }
        return live.trim() === text.trim();
    }

    matches(fileLines, start, segments, exact = false) {
        return (
            start >= 0 &&
            start + segments.length <= fileLines.length &&
            segments.every((seg, i) => this.lineMatches(fileLines[start + i], seg, exact))
        );
    }

    /** Where the code before the change is: at the header line, else the best match in the file. */
    findOriginal(fileLines) {
        const header = this.origStart - 1;
        const before = this.lines('added');
        if (this.matches(fileLines, header, before, true)) {
            return header;
        }
        const starts = hasCode(before) ? [...fileLines.keys()] : [header];
        const trailing = this.trailing();
        const sizes = [before.length, this.lines('removed').length];
        const ranked = starts
            .filter((start) => this.matches(fileLines, start, before))
            .map((start) => [
                sizes.some((size) => this.matches(fileLines, start + size, trailing)) ? 0 : 1,
                this.matches(fileLines, start, before, true) ? 0 : 1,
                Math.abs(start - header),
                start,
            ])
            .sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]);
        return ranked.length ? ranked[0][3] : null;
    }

    /** True when the code after the change is at `start` and is specific enough to prove it. */
    isAppliedAt(fileLines, start, exact) {
        const after = this.lines('removed');
        if (!this.matches(fileLines, start, after, exact)) {
            return false;
        }
        const trailing = this.trailing();
        if (hasCode(after) && hasCode(trailing) && this.matches(fileLines, start + after.length, trailing)) {
            return true;
        }
        return (
            hasCode(after.filter((seg) => seg.type === 'added')) &&
            (exact || start === this.newStart - 1 || hasCode(after.filter((seg) => seg.type === 'context')))
        );
    }

    /** Anchor the hunk at `start`, take context from the file and shift the added lines to its indentation. */
    adoptFileWhitespace(fileLines, start) {
        const trailingStart = this.trailingStart();
        let reference = null;
        let changeSeen = false;
        let removedSeen = false;
        let line = start;
        for (const seg of this.segments.slice(0, trailingStart)) {
            if (seg.type === 'added') {
                changeSeen = true;
                continue;
            }
            const live = lineCore(fileLines[line++]);
            // Added lines follow the first removed line, else the context line right above them.
            const isRemoved = seg.type === 'removed';
            if (live.trim() && !removedSeen && (isRemoved || !changeSeen || !reference)) {
                reference = [seg.text, live];
                removedSeen = isRemoved;
            }
            seg.text = live;
        }

        if (reference) {
            const [patchIndent, fileIndent] = reference.map((text) => text.match(/^[ \t]*/)[0]);
            for (const seg of this.segments.slice(0, trailingStart)) {
                if (seg.type === 'added' && patchIndent !== fileIndent && seg.text.trim()) {
                    seg.text =
                        fileIndent +
                        (seg.text.startsWith(patchIndent)
                            ? seg.text.slice(patchIndent.length)
                            : seg.text.replace(/^[ \t]+/, ''));
                }
            }
        }

        this.newStart += start + 1 - this.origStart;
        this.origStart = start + 1;
    }

    /**
     * Find this hunk in the file: anchors it there, or marks it as already applied.
     * Returns an error when the file has neither the code before the change nor the code after it.
     * @returns {string | null}
     */
    locate(fileLines) {
        this.alreadyApplied = false;
        const header = this.origStart - 1;
        const before = this.lines('added');
        const start = this.findOriginal(fileLines);
        const isExact = start !== null && this.matches(fileLines, start, before, true);
        if (start !== header || !isExact) {
            // The original code may be there again elsewhere, or differ from the new code only in
            // whitespace: the new code wins when it is nearer, or as near and a better match.
            const distances = [...fileLines.keys()]
                .filter((i) => this.isAppliedAt(fileLines, i, start !== null))
                .map((i) => Math.abs(i + 1 - this.newStart));
            const limit = start === null ? Infinity : Math.abs(start - header) + (isExact ? 0 : 1);
            this.alreadyApplied = distances.some((distance) => distance < limit);
            if (this.alreadyApplied) {
                return null;
            }
            if (start === null) {
                return this.mismatchError(fileLines);
            }
        }

        this.adoptFileWhitespace(fileLines, start);
        // A change that only adds lines still finds its original code after it was applied.
        const trailing = this.trailing();
        const after = this.lines('removed');
        const grown = after.length - before.length;
        if (grown > 0 && trailing.length && this.matches(fileLines, start + before.length, trailing)) {
            // The line added may equal the next one: only both together prove it.
            this.alreadyApplied =
                this.matches(fileLines, start, after, true) &&
                this.matches(fileLines, start + after.length, trailing) &&
                hasCode([...after.filter((seg) => seg.type === 'added'), ...trailing]);
            return null;
        }
        for (let i = start - grown; grown > 0 && i <= start && !this.alreadyApplied; i++) {
            this.alreadyApplied = this.isAppliedAt(fileLines, i, true);
        }
        return null;
    }

    mismatchError(fileLines) {
        if (this.origStart < 1) {
            return 'Invalid start line (must be >= 1)';
        }
        const before = this.lines('added');
        const start = this.origStart - 1;
        if (start + before.length > fileLines.length) {
            return `Hunk starts at line ${this.origStart} but file has only ${fileLines.length} lines`;
        }
        const line = before.findIndex((seg, i) => !this.lineMatches(fileLines[start + i], seg, false));
        return `Context mismatch at line ${this.origStart + line}`;
    }
}

class FilePatch {
    /**
     * Represents a patch for a single file.
     */
    constructor(filePath) {
        this.filePath = filePath;
        this.hunks = [];
    }

    addHunk(hunk) {
        this.hunks.push(hunk);
    }

    /** True when the last canApplyTo() found every change in the file already. */
    isAlreadyApplied() {
        return this.hunks.length > 0 && this.hunks.every((hunk) => hunk.alreadyApplied);
    }

    /**
     * Locate every hunk in the file. Also OK when the patch is already applied.
     * @returns {Promise<{ canApply: boolean, error: string | null }>}
     */
    async canApplyTo(filePath) {
        if (!fssync.existsSync(filePath)) {
            // Missing target is OK only if every hunk is pure additions.
            if (this.hunks.some((hunk) => hunk.origLen > 0)) {
                return { canApply: false, error: 'File does not exist and patch contains deletions' };
            }
            return { canApply: true, error: null };
        }

        let fileLines;
        try {
            fileLines = (await readSource(filePath)).split('\n');
        } catch (error) {
            return { canApply: false, error: `Cannot read file: ${error.message}` };
        }

        for (const [i, hunk] of this.hunks.entries()) {
            const error = hunk.locate(fileLines);
            if (error) {
                return { canApply: false, error: `Hunk ${i + 1}: ${error}` };
            }
        }
        return { canApply: true, error: null };
    }
}

/** Lines with a plain `\n` each, plus the line ending the file uses (written back on save). */
function splitKeepingEol(content) {
    const crlf = (content.match(/\r\n/g) || []).length;
    const all = (content.match(/\n/g) || []).length;
    return {
        lines: content.replace(/\r\n/g, '\n').match(/[^\n]*\n|[^\n]+/g) || [],
        eol: crlf > all / 2 ? '\r\n' : '\n',
    };
}

class PatchApplicator {
    /**
     * Parses and applies unified diff patches.
     */
    constructor() {
        console.log('Initialized PatchApplicator');
        const configuredRoots = process.env.PATCHERLY_TARGET_ROOTS || '';
        const envRoots = configuredRoots
            .split(path.delimiter)
            .map((p) => p && p.trim())
            .filter(Boolean)
            .map((p) => path.resolve(p));
        this.allowedTargetRoots = Array.from(new Set([path.resolve(process.cwd()), ...envRoots]));
    }

    isPathWithinAllowedRoots(candidatePath) {
        try {
            const resolved = path.resolve(candidatePath);
            /** Follow symlinks so a path inside the jail cannot escape via link targets. */
            let checkPath = resolved;
            if (fssync.existsSync(resolved)) {
                try {
                    checkPath = fssync.realpathSync.native(resolved);
                } catch {
                    return false;
                }
            }
            return this.allowedTargetRoots.some((root) => {
                let rootReal = path.resolve(root);
                if (fssync.existsSync(rootReal)) {
                    try {
                        rootReal = fssync.realpathSync.native(rootReal);
                    } catch {
                        /* keep resolved root */
                    }
                }
                if (checkPath === rootReal) return true;
                return checkPath.startsWith(rootReal + path.sep);
            });
        } catch {
            return false;
        }
    }

    parsePatch(patchText) {
        /**
         * Parse unified diff format into FilePatch objects.
         * Throws PatchParseError if patch cannot be parsed.
         */
        const filePatches = [];
        const lines = patchText.split('\n');

        let i = 0;
        while (i < lines.length) {
            // Look for file header: --- a/path
            if (lines[i].startsWith('---')) {
                const match = lines[i].match(/^---\s+a\/(.+)$/) || lines[i].match(/^---\s+(.+)$/);
                if (!match) {
                    i++;
                    continue;
                }

                const filePath = match[1].trim();

                // Skip to +++ line
                i++;
                if (i >= lines.length || !lines[i].startsWith('+++')) {
                    throw new PatchParseError(`Missing +++ line after --- for ${filePath}`);
                }

                // Create FilePatch
                const filePatch = new FilePatch(filePath);

                // Parse hunks
                i++;
                while (i < lines.length) {
                    const line = lines[i];

                    // Empty line between hunks
                    if (!line.trim()) {
                        i++;
                        continue;
                    }

                    // New file header - done with this file
                    if (line.startsWith('---')) {
                        break;
                    }

                    // Hunk header: @@ -orig_start,orig_len +new_start,new_len @@
                    if (line.startsWith('@@')) {
                        const { hunk, nextIndex } = this.parseHunk(lines, i);
                        filePatch.addHunk(hunk);
                        i = nextIndex;
                        continue;
                    }

                    i++;
                }

                filePatches.push(filePatch);
            } else {
                i++;
            }
        }

        if (filePatches.length === 0) {
            throw new PatchParseError('No file patches found in patch text');
        }

        return filePatches;
    }

    parseHunk(lines, startIdx) {
        /**
         * Parse a hunk from patch lines.
         * @returns {{ hunk: Hunk, nextIndex: number }} Index of the next line after this hunk (next @@/--- or EOF).
         */
        const hunkHeader = lines[startIdx].replace(/\r$/, '');

        // Parse hunk header: @@ -orig_start,orig_len +new_start,new_len @@ [optional section]
        // Optional trailing text after the second @@ is valid unified-diff (git style).
        const match = hunkHeader.match(/^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/);
        if (!match) {
            throw new PatchParseError(`Invalid hunk header: ${hunkHeader}`);
        }

        const origStart = parseInt(match[1], 10);
        const origLen = parseInt(match[2] || '1', 10);
        const newStart = parseInt(match[3], 10);
        const newLen = parseInt(match[4] || '1', 10);

        const segments = [];

        // Parse hunk content
        let i = startIdx + 1;
        while (i < lines.length) {
            const line = lines[i];

            // End of hunk
            if (line.startsWith('@@') || line.startsWith('---')) {
                break;
            }

            if (line.startsWith(' ')) {
                segments.push({ type: 'context', text: line.substring(1) });
            } else if (line.startsWith('-')) {
                segments.push({ type: 'removed', text: line.substring(1) });
            } else if (line.startsWith('+')) {
                segments.push({ type: 'added', text: line.substring(1) });
            } else if (line.trim() === '') {
                segments.push({ type: 'context', text: '' });
            }

            i++;
        }

        // Blank lines after a hunk are not part of it.
        while (segments.length && segments.at(-1).type === 'context' && segments.at(-1).text === '') {
            segments.pop();
        }

        return {
            hunk: new Hunk(origStart, origLen, newStart, newLen, segments),
            nextIndex: i,
        };
    }

    async applyPatch(filePatch, filePath, dryRun = false, verifySyntax = true) {
        /**
         * Apply a patch to a file.
         * Returns: { success: boolean, message: string, syntaxErrors: string[] | null }
         */
        if (!this.isPathWithinAllowedRoots(filePath)) {
            return {
                success: false,
                message: `File path is outside allowed target roots: ${filePath}`,
                syntaxErrors: null
            };
        }
        // Check if patch can be applied
        const canApply = await filePatch.canApplyTo(filePath);
        if (!canApply.canApply) {
            const out = {
                success: false,
                message: `Cannot apply patch: ${canApply.error}`,
                syntaxErrors: null
            };
            if (isSourceStaleCanApplyError(canApply.error || '')) {
                out.reason = 'source_stale';
            }
            return out;
        }
        if (filePatch.isAlreadyApplied()) {
            return {
                success: true,
                message: `Patch already applied to ${filePath}`,
                syntaxErrors: null,
            };
        }
        try {
            await fs.access(filePath, fssync.constants.W_OK);
        } catch (error) {
            if (WRITE_DENIED_CODES.has(error.code)) {
                return notWritableResult(filePath);
            }
        }

        if (dryRun) {
            return {
                success: true,
                message: `Dry-run: Patch would be applied successfully to ${filePath}`,
                syntaxErrors: null
            };
        }

        // Acquire file lock
        const lock = new FileLock(filePath);
        try {
            await lock.acquire();

            // Read original file
            let originalContent = null;
            try {
                originalContent = await readSource(filePath);
            } catch (error) {
                if (error.code !== 'ENOENT') {
                    throw error;
                }
                // File doesn't exist - will be created
            }
            const { lines: originalLines, eol } = splitKeepingEol(originalContent || '');

            // Apply hunks (in reverse order to maintain line numbers)
            let modifiedLines = [...originalLines];

            // Sort hunks by start line in reverse order
            const sortedHunks = [...filePatch.hunks].sort((a, b) => b.origStart - a.origStart);

            for (const hunk of sortedHunks) {
                if (!hunk.alreadyApplied) {
                    modifiedLines = this.applyHunk(hunk, modifiedLines);
                }
            }

            // Write modified file
            const content = modifiedLines.join('').replace(/\r?\n/g, eol);
            await fs.writeFile(filePath, content, 'utf-8');

            // Verify syntax if requested
            let syntaxErrors = null;
            if (verifySyntax) {
                const syntaxOk = await this.verifySyntax(filePath);
                if (!syntaxOk.valid) {
                    // Restore original file
                    if (originalContent === null) {
                        await fs.unlink(filePath);
                    } else {
                        await fs.writeFile(filePath, originalContent, 'utf-8');
                    }
                    return {
                        success: false,
                        message: `Syntax validation failed: ${syntaxOk.errors.join('; ')}`,
                        syntaxErrors: syntaxOk.errors
                    };
                }
                syntaxErrors = syntaxOk.errors || [];
            }

            return {
                success: true,
                message: `Patch applied successfully to ${filePath}`,
                syntaxErrors
            };
        } catch (error) {
            if (error instanceof PatchApplyError) {
                return {
                    success: false,
                    message: error.message,
                    syntaxErrors: null
                };
            }
            console.error('Error applying patch:', error);
            if (WRITE_DENIED_CODES.has(error.code)) {
                return notWritableResult(filePath);
            }
            return {
                success: false,
                message: `Error applying patch: ${error.message}`,
                syntaxErrors: null
            };
        } finally {
            await lock.release();
        }
    }

    /** Apply one hunk that locate() has anchored. */
    applyHunk(hunk, fileLines) {
        const startIdx = hunk.origStart - 1;
        const remainingStart = startIdx + hunk.lines('added').length;
        const written = hunk.lines('removed');
        if (remainingStart >= fileLines.length) {
            // The file ends here: the trailing context may be the part that was cut off.
            written.push(...hunk.trailing());
        }
        return [
            ...fileLines.slice(0, Math.max(startIdx, 0)),
            ...written.map((seg) => `${lineCore(seg.text)}\n`),
            ...fileLines.slice(Math.max(remainingStart, 0)),
        ];
    }

    async verifySyntax(filePath) {
        /**
         * Verify syntax of a JavaScript/Node.js file.
         * Returns: { valid: boolean, errors: string[] }
         */
        const ext = path.extname(filePath).toLowerCase();
        
        if (!['.js', '.mjs', '.cjs'].includes(ext)) {
            // Node cannot check other files, .jsx and .ts included
            return { valid: true, errors: [] };
        }
        // Without "type": "module", Node before 20 refuses the import lines of a .js file and later
        // versions do not check it at all. A bundler or JSX compiler may read it, so check it as a module.
        const source = fssync.readFileSync(filePath, 'utf-8');
        const asModule = ext === '.js' && /^\s*(import|export)\b/m.test(source);

        try {
            // Try to parse with Node.js syntax checker
            // Use node --check for basic syntax validation
            execFileSync(process.execPath, asModule ? ['--input-type=module', '--check'] : ['--check', filePath], {
                input: asModule ? source : '',
                encoding: 'utf-8',
                stdio: ['pipe', 'pipe', 'pipe'],
                timeout: 5000
            });
            return { valid: true, errors: [] };
        } catch (error) {
            // Extract error message from stderr
            const errorMsg = error.stderr?.toString() || error.message || 'Unknown syntax error';
            if (ext === '.js' && errorMsg.includes("Unexpected token '<'")) {
                return { valid: true, errors: [] }; // JSX: Node cannot check it
            }
            return {
                valid: false,
                errors: [errorMsg]
            };
        }
    }
}

module.exports = {
    PatchApplicator,
    PatchParseError,
    PatchApplyError,
    isSourceStaleCanApplyError,
};

