<?php
/**
 * Browser JavaScript errors: turn a page's report into the same kind of log line
 * the PHP log monitor produces, so the normal ingest path handles it.
 *
 * A report comes from a visitor's browser, so nothing in it is trusted: the token
 * proves it came from a page of this site, and the file, line and column must
 * exist in a readable plugin or theme script on disk.
 */

if (!defined('ABSPATH')) {
    exit;
}

/** Page caches keep HTML for days, so a token stays valid for a week. */
const PATCHERLY_BROWSER_ERROR_TOKEN_DAYS = 7;
/** Different errors accepted per hour: for the whole site, and from one visitor. */
const PATCHERLY_BROWSER_ERRORS_PER_HOUR = 30;
const PATCHERLY_BROWSER_ERRORS_PER_VISITOR = 10;
const PATCHERLY_BROWSER_ERROR_MAX_BYTES = 16384;
/** A longer line means a compressed file: a patch there would be unreadable. */
const PATCHERLY_BROWSER_ERROR_MAX_LINE = 1000;
const PATCHERLY_BROWSER_ERROR_MAX_FILE = 2097152;

/** Signed day stamp, the same for every page rendered that day (cache friendly). */
function patcherly_browser_error_token(?int $day = null): string {
    $day = $day ?? intdiv(time(), DAY_IN_SECONDS);
    return $day . '.' . hash_hmac('sha256', 'patcherly_browser_error|' . $day, wp_salt('nonce'));
}

function patcherly_browser_error_token_valid(string $token): bool {
    // Only the part before the dot: "20813.5e1..." as a number is something else.
    $day = (int) strtok($token, '.');
    $age = intdiv(time(), DAY_IN_SECONDS) - $day;
    return $age >= 0 && $age <= PATCHERLY_BROWSER_ERROR_TOKEN_DAYS
        && hash_equals(patcherly_browser_error_token($day), $token);
}

/** Disk path of a plugin or theme script served by this site, or null. */
function patcherly_script_url_to_path(string $url): ?string {
    $parts = wp_parse_url($url);
    $path = is_array($parts) ? rawurldecode((string) ($parts['path'] ?? '')) : '';
    if (substr($path, -3) !== '.js' || substr($path, -7) === '.min.js' || strpos($path, '..') !== false) {
        return null;
    }
    $roots = [plugins_url() => WP_PLUGIN_DIR, content_url() => WP_CONTENT_DIR];
    if (isset($parts['host'])) {
        $hosts = array_map(static function (string $base): string {
            return strtolower((string) wp_parse_url($base, PHP_URL_HOST));
        }, array_merge(array_keys($roots), [
            home_url(),
            'http://' . sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'] ?? '')),
        ]));
        if (!in_array(strtolower($parts['host']), $hosts, true)) {
            return null;
        }
    }
    foreach ($roots as $base => $dir) {
        $prefix = rtrim((string) wp_parse_url($base, PHP_URL_PATH), '/') . '/';
        if (strpos($path, $prefix) === 0) {
            $file = str_replace('\\', '/', $dir) . '/' . substr($path, strlen($prefix));
            return patcherly_path_is_eligible_wp_app($file) && is_file($file) ? $file : null;
        }
    }
    return null;
}

/** True when that line and column exist in the file and the file is not compressed. */
function patcherly_browser_error_location_exists(string $file, int $line, int $column): bool {
    if ($line < 1 || (int) @filesize($file) > PATCHERLY_BROWSER_ERROR_MAX_FILE) {
        return false;
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES);
    if (!is_array($lines) || !isset($lines[$line - 1])) {
        return false;
    }
    $length = strlen($lines[$line - 1]);
    return $length <= PATCHERLY_BROWSER_ERROR_MAX_LINE && $column >= 0 && $column <= $length + 1;
}

/**
 * Log line for a browser report, or null when no readable plugin or theme file is behind it.
 *
 * Frames in those files get their disk path in the form the stack parsers already read
 * (`at fn (/path/file.js:48:22)`); the others keep only a name, so they are never picked.
 *
 * @param array<string,mixed> $report name, message, stack, url, line, column
 * @return array{log_line:string, file:string, line:int, url:string}|null
 */
function patcherly_browser_error_to_log_line(array $report): ?array {
    $text = static function (string $key, int $max) use ($report): string {
        $value = is_scalar($report[$key] ?? null) ? (string) $report[$key] : '';
        return substr(wp_check_invalid_utf8($value, true), 0, $max);
    };
    $frames = [];
    $found = null;
    $stack = array_slice(explode("\n", $text('stack', 8000)), 0, 30);
    // Syntax errors have no frames: the browser only gives the file and position.
    $stack[] = $text('url', 900) . ':' . (int) $text('line', 10) . ':' . (int) $text('column', 10);
    foreach ($stack as $i => $row) {
        // Chrome: "at fn (URL:1:2)", Firefox and Safari: "fn@URL:1:2".
        if (strlen($row) > 1000 || !preg_match('~^\s*(?:at\s+)?(.*?)[@(\s]*(https?://[^\s()]+):(\d{1,7}):(\d{1,7})\)?\s*$~', $row, $m)) {
            continue;
        }
        if ($i === count($stack) - 1 && $frames !== []) {
            break;
        }
        $name = trim((string) preg_replace('/[^\w$.<>\[\] ]+/', '', substr($m[1], 0, 80)));
        $name = $name !== '' ? $name : '<anonymous>';
        $file = patcherly_script_url_to_path($m[2]);
        if ($file !== null && patcherly_browser_error_location_exists($file, (int) $m[3], (int) $m[4])) {
            $found = $found ?? ['file' => $file, 'line' => (int) $m[3], 'url' => $m[2]];
            $frames[] = "    at {$name} ({$file}:{$m[3]}:{$m[4]})";
        } else {
            $script = basename((string) wp_parse_url($m[2], PHP_URL_PATH));
            $frames[] = "    at {$name} [" . preg_replace('/[^\w.-]+/', '', $script) . ']';
        }
    }
    if ($found === null) {
        return null;
    }
    $type = $text('name', 60);
    $type = preg_match('/^\w*(?:Error|Exception)$/', $type) ? $type : 'Error';
    // Addresses in a message can carry a visitor's query string.
    $message = (string) preg_replace('~(https?://[^\s?#]+)[?#]\S*~', '$1', $text('message', 500));
    $message = trim((string) preg_replace('/[\s\x00-\x1F\x7F]+/', ' ', $message));
    $found['log_line'] = "Uncaught {$type}: {$message}\n" . implode("\n", array_slice($frames, 0, 15));

    // A path inside the message must not redirect the report to another file.
    $expected = [$found['file'], $found['line']];
    return patcherly_extract_source_location($found['log_line']) === $expected
        && patcherly_extract_patch_candidate_location($found['log_line']) === $expected
        ? $found
        : null;
}

/**
 * True when the file changed since its first report and the browser still ran the old copy.
 *
 * The address carries the file time after a change. One with no version at all comes from a
 * page cached earlier, or from a site that removes versions: there it counts as old for as
 * long as a cached page can report.
 */
function patcherly_browser_error_from_old_copy(string $url, int $first_mtime, int $mtime): bool {
    if ($first_mtime === $mtime || strpos($url, (string) $mtime) !== false) {
        return false;
    }
    return strpos($url, 'ver=') !== false
        || time() - $mtime < PATCHERLY_BROWSER_ERROR_TOKEN_DAYS * DAY_IN_SECONDS;
}

/**
 * Count an accepted error: once per file and line per hour, with a cap for one
 * visitor and for the site. Only accepted errors are written to the database.
 */
function patcherly_browser_error_within_limits(string $location, string $visitor): bool {
    $now = time();
    $state = get_transient('patcherly_browser_errors');
    if (!is_array($state) || ($state['until'] ?? 0) <= $now) {
        $state = ['until' => $now + HOUR_IN_SECONDS, 'seen' => [], 'visitors' => []];
    }
    $seen_key = md5($location);
    $visitor_key = substr(hash_hmac('sha256', $visitor, wp_salt('nonce')), 0, 16);
    $from_visitor = $state['visitors'][$visitor_key] ?? 0;
    if (isset($state['seen'][$seen_key])
        || count($state['seen']) >= PATCHERLY_BROWSER_ERRORS_PER_HOUR
        || $from_visitor >= PATCHERLY_BROWSER_ERRORS_PER_VISITOR) {
        return false;
    }
    $state['seen'][$seen_key] = 1;
    $state['visitors'][$visitor_key] = $from_visitor + 1;
    set_transient('patcherly_browser_errors', $state, $state['until'] - $now);
    return true;
}
