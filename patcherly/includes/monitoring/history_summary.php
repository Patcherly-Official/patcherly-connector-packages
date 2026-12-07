<?php
/**
 * Log history summary (first-run setup "What already happened").
 *
 * After pairing, the plugin reads the end of each monitored log once, keeps
 * the error lines of the last N days, groups them here and sends one summary
 * (POST /v1/targets/{id}/history-summary). Nothing from it is ingested as an
 * error. Pure functions: the caller does the HTTP and the file listing.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!function_exists('patcherly_history_parse_event')) {
    /**
     * One log event (first line + stack) to {ts, level, message, file, line}, or null when it is not an error line.
     *
     * @return array{ts:?int,level:string,message:string,file:?string,line:?int}|null
     */
    function patcherly_history_parse_event(string $event): ?array {
        $first = trim((string) strtok($event, "\r\n"));
        if ($first === '') {
            return null;
        }
        $ts = null;
        if (preg_match('/^\[([^\]]+)\]\s*/', $first, $m)) {
            $parsed = strtotime($m[1]);
            $ts = $parsed !== false ? $parsed : null;
            $first = substr($first, strlen($m[0]));
        }
        $levels = [
            'recoverable fatal error' => 'fatal',
            'fatal error'             => 'fatal',
            'parse error'             => 'fatal',
            'warning'                 => 'warning',
            'deprecated'              => 'deprecated',
            'notice'                  => 'notice',
        ];
        $level = null;
        $message = $first;
        if (preg_match('/^(?:PHP\s+)?(Recoverable fatal error|Fatal error|Parse error|Warning|Deprecated|Notice)\s*:\s*/i', $first, $m)) {
            $level = $levels[strtolower($m[1])];
            $message = substr($first, strlen($m[0]));
        } elseif (preg_match('/\b(error|exception)\b/i', $first)) {
            $level = 'error';
        }
        if ($level === null) {
            return null;
        }
        // Keep the message, not where it was thrown (that is file / line).
        $message = preg_replace('/\s+in\s+(?:\/|[A-Za-z]:[\\\\\/])\S+?(?::\d+|\s+on line\s+\d+).*$/i', '', $message);
        $message = trim((string) preg_replace('/\s+/', ' ', (string) $message));
        if ($message === '') {
            return null;
        }
        if (!function_exists('patcherly_extract_source_location')) {
            require_once __DIR__ . '/path_extract.php';
        }
        [$file, $line] = patcherly_extract_source_location($event);
        if (is_string($file) && defined('ABSPATH') && strpos($file, ABSPATH) === 0) {
            $file = substr($file, strlen(ABSPATH));
        }
        return [
            'ts'      => $ts,
            'level'   => $level,
            'message' => function_exists('mb_substr') ? mb_substr($message, 0, 500) : substr($message, 0, 500),
            'file'    => is_string($file) && $file !== '' ? $file : null,
            'line'    => $line !== null ? (int) $line : null,
        ];
    }
}

if (!function_exists('patcherly_history_group_events')) {
    /**
     * Group parsed events by level, message and location, newest window only.
     *
     * @param string[] $events
     * @return array<int,array<string,mixed>> Groups as the API expects, fatal first, then by count.
     */
    function patcherly_history_group_events(array $events, int $since_ts, int $max_groups = 200): array {
        $groups = [];
        foreach ($events as $event) {
            $p = patcherly_history_parse_event((string) $event);
            if ($p === null || ($p['ts'] !== null && $p['ts'] < $since_ts)) {
                continue;
            }
            $key = $p['level'] . "\0" . $p['message'] . "\0" . $p['file'] . "\0" . $p['line'];
            $seen = $p['ts'] !== null ? gmdate('c', $p['ts']) : null;
            if (!isset($groups[$key])) {
                $groups[$key] = [
                    'level'      => $p['level'],
                    'message'    => $p['message'],
                    'file'       => $p['file'],
                    'line'       => $p['line'],
                    'count'      => 0,
                    'first_seen' => $seen,
                    'last_seen'  => $seen,
                ];
            }
            $g = &$groups[$key];
            $g['count']++;
            if ($seen !== null) {
                if ($g['first_seen'] === null || $seen < $g['first_seen']) {
                    $g['first_seen'] = $seen;
                }
                if ($g['last_seen'] === null || $seen > $g['last_seen']) {
                    $g['last_seen'] = $seen;
                }
            }
            unset($g);
        }
        $rank = ['fatal' => 0, 'error' => 1, 'warning' => 2, 'deprecated' => 3, 'notice' => 4];
        $list = array_values($groups);
        usort($list, static function ($a, $b) use ($rank) {
            return [$rank[$a['level']], -$a['count']] <=> [$rank[$b['level']], -$b['count']];
        });
        return array_slice($list, 0, max(0, $max_groups));
    }
}

if (!function_exists('patcherly_history_read_events')) {
    /**
     * Error events from the last $max_bytes of a log file (the first, partial line is dropped).
     *
     * @return string[]
     */
    function patcherly_history_read_events(string $abs_path, int $max_bytes): array {
        if ($max_bytes <= 0 || !is_readable($abs_path)) {
            return [];
        }
        clearstatcache(true, $abs_path);
        $size = (int) @filesize($abs_path);
        if ($size <= 0) {
            return [];
        }
        $start = max(0, $size - $max_bytes);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- binary tail read.
        $handle = @fopen($abs_path, 'rb');
        if ($handle === false) {
            return [];
        }
        @fseek($handle, $start);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- binary tail read.
        $chunk = (string) @fread($handle, $size - $start);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose($handle);
        if ($start > 0) {
            $nl = strpos($chunk, "\n");
            $chunk = $nl === false ? '' : substr($chunk, $nl + 1);
        }
        if ($chunk === '') {
            return [];
        }
        if (!function_exists('patcherly_extract_error_events')) {
            require_once __DIR__ . '/error_event_extract.php';
        }
        if (!function_exists('patcherly_split_log_occurrences')) {
            require_once __DIR__ . '/log_occurrence.php';
        }
        $lines = preg_split('/(?<=\n)/', $chunk);
        $events = [];
        foreach (patcherly_extract_error_events(is_array($lines) ? $lines : [], false) as $event) {
            foreach (patcherly_split_log_occurrences((string) $event) as $occurrence) {
                $events[] = $occurrence;
            }
        }
        return $events;
    }
}
