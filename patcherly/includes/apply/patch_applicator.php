<?php
/**
 * Parse and apply unified-diff patches with WordPress-aware path containment and locking.
 */

if (!defined('ABSPATH')) { exit; }

require_once dirname(__DIR__, 2) . '/includes/storage/storage_paths.php';
require_once dirname(__DIR__, 2) . '/includes/boot/filesystem_helpers.php';

class Patcherly_PatchParseError extends Exception {
}

class Patcherly_PatchApplyError extends Exception {
    /** @var string|null Structured fail code (e.g. source_stale) when known. */
    public $reason = null;

    public function __construct($message = '', $reason = null) {
        parent::__construct($message);
        $this->reason = is_string($reason) && $reason !== '' ? $reason : null;
    }
}

/**
 * True when canApply failed because live file left the patch pre-image (source drift).
 * Path/IO/jail failures are not source_stale.
 */
function patcherly_is_source_stale_can_apply_error($error) {
    $e = is_string($error) ? $error : '';
    if ($e === '') {
        return false;
    }
    return (stripos($e, 'Context mismatch') !== false)
        || (stripos($e, 'Hunk starts at line') !== false);
}

class Patcherly_FileLock {
    /** A lock this old was left behind by a process that was stopped halfway. */
    private const STALE_SECONDS = 300;

    /**
     * Advisory file lock using a sha1-keyed sidecar in wp-content/uploads/patcherly/locks/.
     * Never written next to the target - that would collide with WP auto-updates and expose
     * a public artifact under wp-content/plugins/. Low-level fopen/flock are kept because
     * WP_Filesystem has no O_EXCL or flock equivalent; the lockfile itself never holds tainted data.
     */
    private $filePath;
    private $lockFile;
    private $lockHandle = null;

    public function __construct($filePath) {
        $this->filePath = $filePath;
        $this->lockFile = self::lock_path_for($filePath);
    }

    /** Compute the lockfile path for a target. Public so tests can assert the policy. */
    public static function lock_path_for(string $filePath): string {
        $dir = function_exists('patcherly_locks_dir')
            ? patcherly_locks_dir()
            : trailingslashit(sys_get_temp_dir()) . 'patcherly_locks';
        self::ensure_lock_dir_protection($dir);
        return $dir . '/' . sha1($filePath) . '.lock';
    }

    /** Idempotently create the locks dir and install .htaccess + web.config + index.php deny rules. */
    private static function ensure_lock_dir_protection(string $dir): void {
        if (function_exists('patcherly_ensure_directory_protection')) {
            patcherly_ensure_directory_protection($dir);
            return;
        }
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        if (!is_dir($dir)) {
            return;
        }
        $files = [
            $dir . '/.htaccess'  => "Order Allow,Deny\nDeny from all\n",
            $dir . '/web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <authorization>\n      <deny users=\"*\" />\n    </authorization>\n  </system.webServer>\n</configuration>\n",
            $dir . '/index.php'  => "<?php\n// Silence is golden.\n",
        ];
        foreach ($files as $path => $contents) {
            if (file_exists($path) && filesize($path) > 0) {
                continue;
            }
            try {
                if (function_exists('WP_Filesystem')) {
                    require_once ABSPATH . 'wp-admin/includes/file.php';
                    if (WP_Filesystem()) {
                        global $wp_filesystem;
                        if ($wp_filesystem && $wp_filesystem->put_contents($path, $contents, defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644)) {
                            continue;
                        }
                    }
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem fallback for early-boot / CLI paths.
                @file_put_contents($path, $contents);
            } catch (\Throwable $e) {
                if (function_exists('patcherly_debug_log')) {
                    patcherly_debug_log(__METHOD__ . ': ' . $e->getMessage());
                }
            }
        }
    }

    public function acquire() {
        clearstatcache(true, $this->lockFile);
        if (file_exists($this->lockFile) && time() - (int) @filemtime($this->lockFile) > self::STALE_SECONDS) {
            wp_delete_file($this->lockFile);
        }
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- advisory file lock (O_EXCL via 'x'); WP_Filesystem has no equivalent.
            $this->lockHandle = fopen($this->lockFile, 'x');
            if ($this->lockHandle === false) {
                throw new Patcherly_PatchApplyError(esc_html("File is locked: {$this->filePath}"));
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- writing PID into our own lockfile; not user-visible content.
            fwrite($this->lockHandle, getmypid() . "\n");
            fflush($this->lockHandle);
            return $this;
        } catch (Exception $e) {
            if (file_exists($this->lockFile)) {
                throw new Patcherly_PatchApplyError(esc_html("File is locked: {$this->filePath}"));
            }
            throw $e;
        }
    }

    public function release() {
        if ($this->lockHandle) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- paired with the 'x'-mode fopen above.
            fclose($this->lockHandle);
            $this->lockHandle = null;
            wp_delete_file($this->lockFile);
        }
    }
}

/** One hunk (block of changes) inside a unified diff. */
class Patcherly_Hunk {
    public $origStart;
    public $origLen;
    public $newStart;
    public $newLen;
    /** @var list<array{type:string,text:string}> Diff-body order (context/removed/added). */
    public $segments;
    /** @var bool Set by locate(): the file already has this change, so applying skips it. */
    public $alreadyApplied = false;
    /** @var bool */
    private $whitespaceOnly;

    /**
     * @param list<array{type:string,text:string}> $segments
     */
    public function __construct($origStart, $origLen, $newStart, $newLen, $segments) {
        $this->origStart = $origStart;
        $this->origLen = $origLen;
        $this->newStart = $newStart;
        $this->newLen = $newLen;
        $this->segments = $segments;
        $trimmed = static function (array $seg): string {
            return trim($seg['text']);
        };
        $this->whitespaceOnly = array_map($trimmed, $this->lines('added')) === array_map($trimmed, $this->lines('removed'));
    }

    /** Index after the last change. Context from there on is decorative: AI diffs often invent it. */
    public function trailingStart(): int {
        for ($i = count($this->segments); $i > 0; $i--) {
            if ($this->segments[$i - 1]['type'] !== 'context') {
                return $i;
            }
        }
        return 0;
    }

    /**
     * The code before the change (leave out 'added') or after it (leave out 'removed').
     *
     * @return list<array{type:string,text:string}>
     */
    public function lines(string $leaveOut): array {
        return array_values(array_filter(
            array_slice($this->segments, 0, $this->trailingStart()),
            static function (array $seg) use ($leaveOut): bool {
                return $seg['type'] !== $leaveOut;
            }
        ));
    }

    /** True when a line of this type has a letter, digit or underscore, so not only blanks and brackets. */
    private static function has_code(array $segments, ?string $type = null): bool {
        foreach ($segments as $seg) {
            if (($type === null || $seg['type'] === $type) && preg_match('/[A-Za-z0-9_]/', $seg['text'])) {
                return true;
            }
        }
        return false;
    }

    /** Indentation, trailing spaces and blank lines may differ, unless they are the change itself. */
    private function line_matches(string $line, array $seg, bool $exact): bool {
        $line = rtrim($line, "\r\n");
        $text = rtrim($seg['text'], "\r\n");
        if ($line === $text) {
            return true;
        }
        if ($exact || ($this->whitespaceOnly && $seg['type'] !== 'context')) {
            return false;
        }
        return trim($line) === trim($text);
    }

    private function matches(array $fileLines, int $start, array $segments, bool $exact = false): bool {
        if ($start < 0 || $start + count($segments) > count($fileLines)) {
            return false;
        }
        foreach ($segments as $i => $seg) {
            if (!$this->line_matches($fileLines[$start + $i], $seg, $exact)) {
                return false;
            }
        }
        return true;
    }

    /** Where the code before the change is: at the header line, else the best match in the file. */
    private function find_original(array $fileLines): ?int {
        $header = $this->origStart - 1;
        $before = $this->lines('added');
        if ($this->matches($fileLines, $header, $before, true)) {
            return $header;
        }
        $starts = self::has_code($before) ? array_keys($fileLines) : [$header];
        $trailing = array_slice($this->segments, $this->trailingStart());
        $best = null;
        $bestRank = null;
        foreach ($starts as $start) {
            if (!$this->matches($fileLines, $start, $before)) {
                continue;
            }
            $rank = [
                (int) !($this->matches($fileLines, $start + count($before), $trailing)
                    || $this->matches($fileLines, $start + count($this->lines('removed')), $trailing)),
                (int) !$this->matches($fileLines, $start, $before, true),
                abs($start - $header),
            ];
            if ($bestRank === null || $rank < $bestRank) {
                $best = $start;
                $bestRank = $rank;
            }
        }
        return $best;
    }

    /** True when the code after the change is at $start and is specific enough to prove it. */
    private function is_applied_at(array $fileLines, int $start, bool $exact): bool {
        $after = $this->lines('removed');
        if (!$this->matches($fileLines, $start, $after, $exact)) {
            return false;
        }
        $trailing = array_slice($this->segments, $this->trailingStart());
        if (self::has_code($after) && self::has_code($trailing)
            && $this->matches($fileLines, $start + count($after), $trailing)) {
            return true;
        }
        return self::has_code($after, 'added')
            && ($exact || $start === $this->newStart - 1 || self::has_code($after, 'context'));
    }

    /** Anchor the hunk at $start, take context from the file and shift the added lines to its indentation. */
    private function adopt_file_whitespace(array $fileLines, int $start): void {
        $trailingStart = $this->trailingStart();
        $reference = null;
        $changeSeen = false;
        $removedSeen = false;
        $line = $start;
        for ($i = 0; $i < $trailingStart; $i++) {
            ['type' => $type, 'text' => $text] = $this->segments[$i];
            if ($type === 'added') {
                $changeSeen = true;
                continue;
            }
            $live = rtrim($fileLines[$line++], "\r\n");
            $this->segments[$i]['text'] = $live;
            // Added lines follow the first removed line, else the context line right above them.
            $isRemoved = $type === 'removed';
            if (trim($live) !== '' && !$removedSeen && ($isRemoved || !$changeSeen || $reference === null)) {
                $reference = [$text, $live];
                $removedSeen = $isRemoved;
            }
        }

        if ($reference !== null) {
            [$patchIndent, $fileIndent] = array_map(static function (string $text): string {
                return substr($text, 0, strspn($text, " \t"));
            }, $reference);
            for ($i = 0; $i < $trailingStart; $i++) {
                ['type' => $type, 'text' => $text] = $this->segments[$i];
                if ($type === 'added' && $patchIndent !== $fileIndent && trim($text) !== '') {
                    $this->segments[$i]['text'] = $fileIndent . (strncmp($text, $patchIndent, strlen($patchIndent)) === 0
                        ? substr($text, strlen($patchIndent))
                        : ltrim($text, " \t"));
                }
            }
        }

        $this->newStart += $start + 1 - $this->origStart;
        $this->origStart = $start + 1;
    }

    /**
     * Find this hunk in the file: anchors it there, or marks it as already applied.
     *
     * @return string|null Error when the file has neither the code before the change nor the code after it.
     */
    public function locate(array $fileLines): ?string {
        $this->alreadyApplied = false;
        $header = $this->origStart - 1;
        $before = $this->lines('added');
        $start = $this->find_original($fileLines);
        $isExact = $start !== null && $this->matches($fileLines, $start, $before, true);
        if ($start !== $header || !$isExact) {
            // The original code may be there again elsewhere, or differ from the new code only in
            // whitespace: the new code wins when it is nearer, or as near and a better match.
            $distance = null;
            foreach (array_keys($fileLines) as $i) {
                if ($this->is_applied_at($fileLines, $i, $start !== null)) {
                    $distance = min($distance ?? PHP_INT_MAX, abs($i + 1 - $this->newStart));
                }
            }
            $this->alreadyApplied = $distance !== null
                && ($start === null || $distance < abs($start - $header) + (int) !$isExact);
            if ($this->alreadyApplied) {
                return null;
            }
            if ($start === null) {
                return $this->mismatch_error($fileLines);
            }
        }

        $this->adopt_file_whitespace($fileLines, $start);
        // A change that only adds lines still finds its original code after it was applied.
        $trailing = array_slice($this->segments, $this->trailingStart());
        $after = $this->lines('removed');
        $grown = count($after) - count($before);
        if ($grown > 0 && $trailing !== [] && $this->matches($fileLines, $start + count($before), $trailing)) {
            // The line added may equal the next one: only both together prove it.
            $this->alreadyApplied = $this->matches($fileLines, $start, $after, true)
                && $this->matches($fileLines, $start + count($after), $trailing)
                && (self::has_code($after, 'added') || self::has_code($trailing));
            return null;
        }
        for ($i = $start - $grown; $grown > 0 && $i <= $start && !$this->alreadyApplied; $i++) {
            $this->alreadyApplied = $this->is_applied_at($fileLines, $i, true);
        }
        return null;
    }

    private function mismatch_error(array $fileLines): string {
        if ($this->origStart < 1) {
            return 'Invalid start line (must be >= 1)';
        }
        $before = $this->lines('added');
        if ($this->origStart - 1 + count($before) > count($fileLines)) {
            return "Hunk starts at line {$this->origStart} but file has only " . count($fileLines) . ' lines';
        }
        $line = $this->origStart;
        foreach ($before as $seg) {
            if (!$this->line_matches($fileLines[$line - 1], $seg, false)) {
                break;
            }
            $line++;
        }
        return "Context mismatch at line {$line}";
    }
}

/** A patch for a single file, composed of one or more hunks. */
class Patcherly_FilePatch {
    public $filePath;
    public $hunks = [];
    
    public function __construct($filePath) {
        $this->filePath = $filePath;
    }
    
    public function addHunk($hunk) {
        $this->hunks[] = $hunk;
    }

    /** True when the last canApplyTo() found every change in the file already. */
    public function isAlreadyApplied(): bool {
        foreach ($this->hunks as $hunk) {
            if (!$hunk->alreadyApplied) {
                return false;
            }
        }
        return $this->hunks !== [];
    }
    
    /**
     * Locate every hunk in the file. Also OK when the patch is already applied.
     *
     * @return array{canApply:bool, error:string|null}
     */
    public function canApplyTo($filePath) {
        if (!file_exists($filePath)) {
            // Missing target is OK only if every hunk is pure additions.
            foreach ($this->hunks as $hunk) {
                if ($hunk->origLen > 0) {
                    return ['canApply' => false, 'error' => 'File does not exist and patch contains deletions'];
                }
            }
            return ['canApply' => true, 'error' => null];
        }

        $content = file_get_contents($filePath);
        if ($content === false) {
            return ['canApply' => false, 'error' => 'Cannot read file'];
        }
        $fileLines = explode("\n", $content);
        foreach ($this->hunks as $i => $hunk) {
            $error = $hunk->locate($fileLines);
            if ($error !== null) {
                return ['canApply' => false, 'error' => 'Hunk ' . ($i + 1) . ": {$error}"];
            }
        }
        return ['canApply' => true, 'error' => null];
    }
}

class Patcherly_PatchApplicator {
    public function __construct() {}

    /** True iff $filePath resolves inside ABSPATH (strict path-segment boundary, no sibling-prefix matches). */
    private function is_path_safe($filePath) {
        $abspath = ABSPATH;
        $realPath = realpath($filePath);
        $realAbspath = realpath($abspath);

        if ($realPath === false || $realAbspath === false) {
            return false;
        }

        $sep = DIRECTORY_SEPARATOR;
        $abs = rtrim($realAbspath, $sep);
        $prefix = $abs . $sep;
        return $realPath === $abs || strpos($realPath, $prefix) === 0;
    }

    /** Parse unified diff text into FilePatch objects. Throws Patcherly_PatchParseError on malformed input. */
    public function parsePatch($patchText) {
        $filePatches = [];
        $lines = explode("\n", $patchText);
        
        $i = 0;
        while ($i < count($lines)) {
            // Look for file header: --- a/path
            if (strpos($lines[$i], '---') === 0) {
                if (preg_match('/^---\s+a\/(.+)$/', $lines[$i], $matches) ||
                    preg_match('/^---\s+(.+)$/', $lines[$i], $matches)) {
                    $filePath = trim($matches[1]);
                    
                    // Skip to +++ line
                    $i++;
                    if ($i >= count($lines) || strpos($lines[$i], '+++') !== 0) {
                        throw new Patcherly_PatchParseError(esc_html("Missing +++ line after --- for {$filePath}"));
                    }
                    
                    // Create FilePatch
                    $filePatch = new Patcherly_FilePatch($filePath);
                    
                    // Parse hunks
                    $i++;
                    while ($i < count($lines)) {
                        $line = $lines[$i];
                        
                        // Empty line between hunks
                        if (!trim($line)) {
                            $i++;
                            continue;
                        }
                        
                        // New file header - done with this file
                        if (strpos($line, '---') === 0) {
                            break;
                        }
                        
                        // Hunk header: @@ -orig_start,orig_len +new_start,new_len @@
                        if (strpos($line, '@@') === 0) {
                            list($hunk, $i) = $this->parseHunk($lines, $i);
                            $filePatch->addHunk($hunk);
                            continue;
                        }
                        
                        $i++;
                    }
                    
                    $filePatches[] = $filePatch;
                } else {
                    $i++;
                }
            } else {
                $i++;
            }
        }
        
        if (empty($filePatches)) {
            throw new Patcherly_PatchParseError('No file patches found in patch text');
        }
        
        return $filePatches;
    }
    
    /** Parse one hunk starting at $startIdx; returns [Hunk, next_index]. */
    private function parseHunk($lines, $startIdx) {
        $hunkHeader = rtrim($lines[$startIdx], "\r\n");

        // Optional trailing text after the second @@ is valid unified-diff (git style).
        if (!preg_match('/^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/', $hunkHeader, $matches)) {
            throw new Patcherly_PatchParseError(esc_html("Invalid hunk header: {$hunkHeader}"));
        }
        
        $origStart = intval($matches[1]);
        $origLen = intval($matches[2] ?? 1);
        $newStart = intval($matches[3]);
        $newLen = intval($matches[4] ?? 1);
        
        $segments = [];

        $i = $startIdx + 1;
        while ($i < count($lines)) {
            $line = $lines[$i];

            if (strpos($line, '@@') === 0 || strpos($line, '---') === 0) {
                break;
            }

            if (strpos($line, ' ') === 0) {
                $segments[] = ['type' => 'context', 'text' => substr($line, 1)];
            } elseif (strpos($line, '-') === 0) {
                $segments[] = ['type' => 'removed', 'text' => substr($line, 1)];
            } elseif (strpos($line, '+') === 0) {
                $segments[] = ['type' => 'added', 'text' => substr($line, 1)];
            } elseif (trim($line) === '') {
                $segments[] = ['type' => 'context', 'text' => ''];
            }

            $i++;
        }

        // Blank lines after a hunk are not part of it.
        while ($segments !== [] && end($segments) === ['type' => 'context', 'text' => '']) {
            array_pop($segments);
        }

        return [new Patcherly_Hunk($origStart, $origLen, $newStart, $newLen, $segments), $i];
    }

    /**
     * Apply a FilePatch under an advisory lock with an optional syntax check (PHP and JavaScript).
     *
     * @return array{success:bool, message:string, syntaxErrors:array|null}
     */
    public function applyPatch($filePatch, $filePath, $dryRun = false, $verifySyntax = true) {
        if (!$this->is_path_safe($filePath)) {
            return [
                'success' => false,
                'message' => 'File path is not safe (outside WordPress root)',
                'syntaxErrors' => null
            ];
        }

        $canApply = $filePatch->canApplyTo($filePath);
        if (!$canApply['canApply']) {
            $out = [
                'success' => false,
                'message' => "Cannot apply patch: {$canApply['error']}",
                'syntaxErrors' => null
            ];
            if (patcherly_is_source_stale_can_apply_error($canApply['error'] ?? '')) {
                $out['reason'] = 'source_stale';
            }
            return $out;
        }
        if ($filePatch->isAlreadyApplied()) {
            return [
                'success' => true,
                'message' => "Patch already applied to {$filePath}",
                'syntaxErrors' => null
            ];
        }
        if (file_exists($filePath) && !patcherly_fs_can_write_file($filePath)) {
            return self::not_writable_result($filePath);
        }
        
        if ($dryRun) {
            return [
                'success' => true,
                'message' => "Dry-run: Patch would be applied successfully to {$filePath}",
                'syntaxErrors' => null
            ];
        }

        $lock = new Patcherly_FileLock($filePath);
        try {
            $lock->acquire();

            $originalContent = file_exists($filePath) ? file_get_contents($filePath) : null;
            if ($originalContent === false) {
                throw new Exception('Cannot read file');
            }
            [$originalLines, $eol] = $this->splitKeepingEol((string) $originalContent);

            // Apply hunks in reverse order so line numbers remain valid as we mutate.
            $modifiedLines = $originalLines;
            usort($filePatch->hunks, function($a, $b) {
                return $b->origStart - $a->origStart;
            });

            foreach ($filePatch->hunks as $hunk) {
                if (!$hunk->alreadyApplied) {
                    $modifiedLines = $this->applyHunk($hunk, $modifiedLines);
                }
            }

            $content = preg_replace('/\r?\n/', $eol, implode('', $modifiedLines));

            // Checked before the write, so visitors never get a broken file.
            $syntaxOk = $verifySyntax
                ? $this->verifySyntax($filePath, $content, (string) $originalContent)
                : ['valid' => true, 'errors' => null];
            if (!$syntaxOk['valid']) {
                $lock->release();
                return [
                    'success' => false,
                    'message' => 'Syntax validation failed: ' . implode('; ', $syntaxOk['errors']),
                    'syntaxErrors' => $syntaxOk['errors']
                ];
            }

            if (!patcherly_write_file_contents($filePath, $content) || @file_get_contents($filePath) !== $content) {
                $lock->release();
                return self::not_writable_result($filePath);
            }

            $lock->release();
            
            return [
                'success' => true,
                'message' => "Patch applied successfully to {$filePath}",
                'syntaxErrors' => $syntaxOk['errors']
            ];
        } catch (Patcherly_PatchApplyError $e) {
            $lock->release();
            return [
                'success' => false,
                'message' => $e->getMessage(),
                'syntaxErrors' => null
            ];
        } catch (Exception $e) {
            $lock->release();
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log("Patcherly PatchApplicator: Error applying patch: {$e->getMessage()}");
            }
            return [
                'success' => false,
                'message' => "Error applying patch: {$e->getMessage()}",
                'syntaxErrors' => null
            ];
        }
    }
    
    /** The write failed: a problem with the file on the site, not with the patch. */
    private static function not_writable_result(string $filePath): array {
        return [
            'success' => false,
            'message' => "The site cannot write to {$filePath}. " . (
                function_exists('is_user_logged_in') && is_user_logged_in()
                    ? "Check the file's permissions or owner, then retry the fix."
                    : "Some hosts, such as WP Engine, allow it only while an administrator is logged in: use Retry Patch in wp-admin."
            ),
            'syntaxErrors' => null,
            'reason' => 'file_not_writable',
        ];
    }

    /**
     * Lines with a plain "\n" each, plus the line ending the file uses (written back on save).
     *
     * @return array{0: string[], 1: string}
     */
    private function splitKeepingEol(string $content): array {
        $eol = substr_count($content, "\r\n") * 2 > substr_count($content, "\n") ? "\r\n" : "\n";
        $lines = preg_split('/(?<=\n)/', str_replace("\r\n", "\n", $content), -1, PREG_SPLIT_NO_EMPTY);
        return [$lines ?: [], $eol];
    }

    /** Apply one hunk that locate() has anchored. */
    private function applyHunk($hunk, $fileLines) {
        $startIdx = $hunk->origStart - 1;
        $remainingStart = $startIdx + count($hunk->lines('added'));
        $written = $hunk->lines('removed');
        if ($remainingStart >= count($fileLines)) {
            // The file ends here: the trailing context may be the part that was cut off.
            $written = array_merge($written, array_slice($hunk->segments, $hunk->trailingStart()));
        }
        $newLines = array_map(static function (array $seg): string {
            return rtrim($seg['text'], "\r\n") . "\n";
        }, $written);
        return array_merge(
            array_slice($fileLines, 0, max($startIdx, 0)),
            $newLines,
            array_slice($fileLines, max($remainingStart, 0))
        );
    }

    /** Check the patched code of a file. $original is the code before the patch, '' for a new file. */
    private function verifySyntax(string $filePath, string $code, string $original): array {
        $ext = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));

        if ($ext === 'js' || $ext === 'mjs') {
            // A file our parser cannot read before the patch either says nothing about the patch.
            $error = self::javascriptSyntaxError($code);
            $valid = $error === null || self::javascriptSyntaxError($original) !== null;
            return ['valid' => $valid, 'errors' => $valid ? [] : [$error]];
        }
        if ($ext !== 'php' && $ext !== 'phtml') {
            return ['valid' => true, 'errors' => []];
        }

        try {
            token_get_all($code, TOKEN_PARSE);
            return ['valid' => true, 'errors' => []];
        } catch (ParseError $e) {
            return [
                'valid' => false,
                'errors' => ["Syntax parse error on line {$e->getLine()}: {$e->getMessage()}"]
            ];
        } catch (Exception $e) {
            return [
                'valid' => false,
                'errors' => ["Syntax check error: {$e->getMessage()}"]
            ];
        }
    }

    /** First syntax error in JavaScript code, or null when it parses or cannot be checked. */
    private static function javascriptSyntaxError(string $code): ?string {
        // Parsing takes about 100 bytes of memory per byte of code.
        if (strlen($code) > 512 * 1024) {
            return null;
        }
        if (function_exists('wp_raise_memory_limit')) {
            wp_raise_memory_limit('admin');
        }
        spl_autoload_register([self::class, 'autoloadJavascriptParser']);
        $found = null;
        try {
            // Browsers read a file as a classic script or as a module; report the attempt that got further.
            foreach (['script', 'module'] as $sourceType) {
                try {
                    \Peast\Peast::latest($code, ['sourceType' => $sourceType])->parse();
                    return null;
                } catch (\Peast\Syntax\Exception $e) {
                    if ($found === null || $e->getPosition()->getIndex() > $found->getPosition()->getIndex()) {
                        $found = $e;
                    }
                }
            }
        } catch (Throwable $e) {
            // The parser itself cannot run here (no mbstring, other encoding): not a syntax error.
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log("Patcherly PatchApplicator: JavaScript not checked: {$e->getMessage()}");
            }
            return null;
        } finally {
            spl_autoload_unregister([self::class, 'autoloadJavascriptParser']);
        }
        return "JavaScript syntax error on line {$found->getPosition()->getLine()}: {$found->getMessage()}";
    }

    /** Peast, a JavaScript parser written in PHP, bundled in includes/third-party. */
    public static function autoloadJavascriptParser(string $class): void {
        if (strpos($class, 'Peast\\') === 0) {
            $file = dirname(__DIR__) . '/third-party/peast/' . str_replace('\\', '/', $class) . '.php';
            if (is_readable($file)) {
                require_once $file;
            }
        }
    }
}

