<?php
/**
 * Standalone file-context excerpt reader for ingest and inbound file-content callbacks.
 *
 * Library-only - must NOT register wp_ajax actions. Loaded by the main plugin and Rescue MU-plugin.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('PATCHERLY_FILE_CONTEXT_LINES')) {
    /** Lines on each side of the error: the default, and the most one read may ask for. */
    define('PATCHERLY_FILE_CONTEXT_LINES', 50);
    define('PATCHERLY_FILE_CONTEXT_MAX_LINES', 5000);
    /** The API refuses excerpts over 128 KB: larger ones are read again with a tenth of the lines. */
    define('PATCHERLY_FILE_CONTEXT_MAX_BYTES', 120000);
}

if (!function_exists('patcherly_path_is_within')) {
    /**
     * Defence-in-depth path containment: candidate must equal $root or be a real descendant.
     *
     * @param string $candidate realpath()-canonical file path
     * @param string $root      realpath()-canonical root directory
     */
    function patcherly_path_is_within($candidate, $root): bool {
        if (!is_string($candidate) || $candidate === '' || !is_string($root) || $root === '') {
            return false;
        }
        $root_real = realpath($root);
        if ($root_real === false) {
            return false;
        }
        $root_with_sep = rtrim($root_real, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        return $candidate === $root_real || strpos($candidate, $root_with_sep) === 0;
    }
}

if (!function_exists('patcherly_file_context_allowed_roots')) {
    /**
     * @return list<string> Canonical allowed roots for WordPress file reads.
     */
    function patcherly_file_context_allowed_roots(): array {
        $roots = [];
        if (defined('ABSPATH') && is_string(ABSPATH) && ABSPATH !== '') {
            $roots[] = ABSPATH;
        }
        if (function_exists('wp_upload_dir')) {
            $uploads = wp_upload_dir();
            if (is_array($uploads) && !empty($uploads['basedir']) && is_string($uploads['basedir'])) {
                $roots[] = $uploads['basedir'];
            }
        }
        return $roots;
    }
}

if (!function_exists('patcherly_file_context_path_allowed')) {
    function patcherly_file_context_path_allowed(string $real_path): bool {
        foreach (patcherly_file_context_allowed_roots() as $root) {
            if (patcherly_path_is_within($real_path, $root)) {
                return true;
            }
        }
        return false;
    }
}

if (!function_exists('patcherly_normalize_file_context_path_key')) {
    /** Normalize paths for allowance map keys (slash + lower on Windows-ish). */
    function patcherly_normalize_file_context_path_key(string $file_path): string {
        $norm = str_replace('\\', '/', trim($file_path));
        $real = @realpath($file_path);
        if (is_string($real) && $real !== '') {
            $norm = str_replace('\\', '/', $real);
        }
        return strtolower($norm);
    }
}

if (!function_exists('patcherly_remember_file_context_path')) {
    /**
     * Remember a path seen at ingest so HMAC file-content callbacks can be
     * error-scoped without an extra API round-trip.
     */
    function patcherly_remember_file_context_path(string $file_path): void {
        $key = patcherly_normalize_file_context_path_key($file_path);
        if ($key === '') {
            return;
        }
        $list = get_transient('patcherly_recent_fc_paths');
        if (!is_array($list)) {
            $list = [];
        }
        $list[$key] = time();
        $cutoff = time() - DAY_IN_SECONDS;
        foreach ($list as $k => $ts) {
            if (!is_int($ts) || $ts < $cutoff) {
                unset($list[$k]);
            }
        }
        if (count($list) > 200) {
            asort($list);
            $list = array_slice($list, -200, null, true);
        }
        set_transient('patcherly_recent_fc_paths', $list, DAY_IN_SECONDS);
    }
}

if (!function_exists('patcherly_register_file_context_allowance')) {
    /** Bind a concrete path to an error_id for subsequent file-content reads. */
    function patcherly_register_file_context_allowance(string $error_id, string $file_path): void {
        $error_id = sanitize_text_field($error_id);
        if ($error_id === '') {
            return;
        }
        $path_key = patcherly_normalize_file_context_path_key($file_path);
        if ($path_key === '') {
            return;
        }
        $tkey = 'patcherly_fc_' . md5($error_id);
        $allowed = get_transient($tkey);
        if (!is_array($allowed)) {
            $allowed = [];
        }
        $allowed[$path_key] = time();
        set_transient($tkey, $allowed, DAY_IN_SECONDS);
    }
}

if (!function_exists('patcherly_allow_stack_files_for_error')) {
    /** Allow the plugin/theme files behind the error. Core files and wp-config.php never are. */
    function patcherly_allow_stack_files_for_error(string $error_id, string $log_line): void {
        patcherly_ensure_file_context_helpers();
        foreach (patcherly_related_file_locations($log_line) as [$path]) {
            patcherly_register_file_context_allowance($error_id, $path);
        }
    }
}

if (!function_exists('patcherly_file_context_path_allowed_for_error')) {
    /**
     * True when $file_path is registered for $error_id or was recently ingested
     * (first successful match binds the path to the error_id).
     */
    function patcherly_file_context_path_allowed_for_error(string $error_id, string $file_path): bool {
        $error_id = sanitize_text_field($error_id);
        if ($error_id === '') {
            return false;
        }
        $path_key = patcherly_normalize_file_context_path_key($file_path);
        if ($path_key === '') {
            return false;
        }
        $tkey = 'patcherly_fc_' . md5($error_id);
        $allowed = get_transient($tkey);
        if (is_array($allowed) && isset($allowed[$path_key])) {
            return true;
        }
        $recent = get_transient('patcherly_recent_fc_paths');
        if (is_array($recent) && isset($recent[$path_key])) {
            patcherly_register_file_context_allowance($error_id, $file_path);
            return true;
        }
        // Same-directory related_path: when Pass2 asks for helpers.php next to the
        // primary extract file (patch candidate), allow it if a sibling path is
        // already registered or recently ingested - still under ABSPATH / uploads roots only.
        $candidate_real = @realpath($file_path);
        if (is_string($candidate_real) && $candidate_real !== '' && patcherly_file_context_path_allowed($candidate_real)) {
            $candidate_dir = strtolower(str_replace('\\', '/', dirname($candidate_real)));
            $seed_maps = [];
            if (is_array($allowed)) {
                $seed_maps[] = $allowed;
            }
            if (is_array($recent)) {
                $seed_maps[] = $recent;
            }
            foreach ($seed_maps as $map) {
                foreach (array_keys($map) as $seed_key) {
                    if (!is_string($seed_key) || $seed_key === '') {
                        continue;
                    }
                    $seed_dir = strtolower(str_replace('\\', '/', dirname($seed_key)));
                    if ($seed_dir !== '' && $seed_dir === $candidate_dir) {
                        patcherly_register_file_context_allowance($error_id, $file_path);
                        return true;
                    }
                }
            }
        }
        // No broad WP_CONTENT_DIR fallback - a leaked HMAC must not read arbitrary
        // themes/plugins/uploads. Paths must be registered, recently ingested, or
        // same-directory related to one of those.
        return false;
    }
}

if (!function_exists('patcherly_ensure_file_context_helpers')) {
    function patcherly_ensure_file_context_helpers(): void {
        if (!function_exists('patcherly_extract_file_path')) {
            $path_extract = dirname(__DIR__, 2) . '/includes/monitoring/path_extract.php';
            if (is_readable($path_extract)) {
                require_once $path_extract;
            }
        }
        if (!function_exists('patcherly_sanitize_sensitive_data')) {
            $sanitizer = dirname(__DIR__, 2) . '/includes/security/sanitizer.php';
            if (is_readable($sanitizer)) {
                require_once $sanitizer;
            }
        }
    }
}

if (!function_exists('patcherly_read_file_context_excerpt')) {
    /**
     * Read a bounded sanitized excerpt from disk (same shape as ajax file-content success).
     *
     * @return array<string,mixed>|null
     */
    function patcherly_read_file_context_excerpt(
        string $file_path,
        ?int $line_number = null,
        int $context_lines = 50
    ): ?array {
        patcherly_ensure_file_context_helpers();
        $file_path = trim($file_path);
        if ($file_path === '') {
            return null;
        }
        $context_lines = max(1, min(PATCHERLY_FILE_CONTEXT_MAX_LINES, $context_lines));
        $real_path = realpath($file_path);
        if ($real_path === false || !is_file($real_path)) {
            return null;
        }
        if (!patcherly_file_context_path_allowed($real_path)) {
            return null;
        }
        $file_contents = @file_get_contents($real_path);
        if ($file_contents === false) {
            return null;
        }
        $lines = explode("\n", $file_contents);
        $total_lines = count($lines);
        $start_line = 1;
        $end_line = $total_lines;
        if ($line_number !== null && $line_number > 0) {
            $start_line = max(1, $line_number - $context_lines);
            $end_line = min($total_lines, $line_number + $context_lines);
        }
        $extracted_lines = array_slice($lines, $start_line - 1, $end_line - $start_line + 1);
        $content = implode("\n", $extracted_lines);
        if (strlen($content) > PATCHERLY_FILE_CONTEXT_MAX_BYTES && $context_lines > PATCHERLY_FILE_CONTEXT_LINES && $line_number > 0) {
            return patcherly_read_file_context_excerpt($file_path, $line_number, max(PATCHERLY_FILE_CONTEXT_LINES, intdiv($context_lines, 10)));
        }
        if (!function_exists('patcherly_sanitize_sensitive_data')) {
            return null;
        }
        $result = patcherly_sanitize_sensitive_data($content);
        // The sanitizer counts from the excerpt start; the API expects file lines.
        $redacted_ranges = array_map(function ($range) use ($start_line) {
            return [$range[0] + $start_line - 1, $range[1] + $start_line - 1];
        }, $result['redacted_ranges']);
        return [
            'content' => $result['content'],
            'redacted_ranges' => $redacted_ranges,
            'start_line' => $start_line,
            'end_line' => $end_line,
            'total_lines' => $total_lines,
            'file_path' => $file_path,
            'line_number' => $line_number,
        ];
    }
}

if (!function_exists('patcherly_related_file_locations')) {
    /**
     * Plugin/theme files behind an error: for a name missing in a browser the PHP code that
     * loads the scripts, then the files of the stack trace.
     *
     * @return list<array{0:string,1:?int}>
     */
    function patcherly_related_file_locations(string $log_line): array {
        $locations = patcherly_collect_stack_locations($log_line);
        $script = (string) ($locations[0][0] ?? '');
        if (preg_match('#^(.*/wp-content/(?:plugins|themes|mu-plugins)/[^/]+)/.*\.js$#i', str_replace('\\', '/', $script), $m)) {
            require_once __DIR__ . '/script_loaders.php';
            $folders = [$m[1]];
            if (function_exists('get_stylesheet_directory')) {
                array_push($folders, get_stylesheet_directory(), get_template_directory());
            }
            $locations = array_merge(patcherly_find_script_loaders($log_line, $script, $folders), $locations);
        }
        return array_values(array_filter($locations, static function (array $location): bool {
            return patcherly_path_is_eligible_wp_app($location[0]);
        }));
    }
}

if (!function_exists('patcherly_related_file_context_excerpts')) {
    /**
     * Excerpts of the other plugin/theme files behind the error.
     *
     * Sent with the error because many hosts block the API's later file requests. The
     * paths are remembered too, so those requests are allowed where the host lets them in.
     *
     * @return list<array<string,mixed>>
     */
    function patcherly_related_file_context_excerpts(string $log_line, string $primary_path, int $context_lines): array {
        $excerpts = [];
        if (!function_exists('patcherly_collect_stack_locations')) {
            return $excerpts;
        }
        $primary_key = patcherly_normalize_file_context_path_key($primary_path);
        foreach (patcherly_related_file_locations($log_line) as [$path, $line]) {
            if (patcherly_normalize_file_context_path_key($path) === $primary_key) {
                continue;
            }
            $excerpt = patcherly_read_file_context_excerpt($path, $line, $context_lines);
            if ($excerpt === null) {
                continue;
            }
            patcherly_remember_file_context_path($path);
            $excerpts[] = $excerpt;
            // The analysis reads three files at most: the failing one and two more.
            if (count($excerpts) === 2) {
                break;
            }
        }
        return $excerpts;
    }
}

if (!function_exists('patcherly_build_ingest_file_context')) {
    /**
     * Build ingest_file_context object for a log line or explicit path/line.
     *
     * @return array<string,mixed>|null
     */
    function patcherly_build_ingest_file_context(
        string $log_line,
        string $capture_source = 'log_monitor',
        ?string $file_path = null,
        ?int $line_number = null,
        int $context_lines = 50
    ): ?array {
        patcherly_ensure_file_context_helpers();
        if ($file_path === null || $file_path === '') {
            $file_path = function_exists('patcherly_extract_file_path')
                ? patcherly_extract_file_path($log_line)
                : null;
        }
        if (!$file_path) {
            return null;
        }
        if ($line_number === null && function_exists('patcherly_extract_line_number')) {
            $line_number = patcherly_extract_line_number($log_line);
        }
        $excerpt = patcherly_read_file_context_excerpt($file_path, $line_number, $context_lines);
        if ($excerpt === null) {
            return null;
        }
        $excerpt['capture_source'] = $capture_source;
        patcherly_remember_file_context_path((string) $excerpt['file_path']);
        $related = patcherly_related_file_context_excerpts($log_line, $file_path, $context_lines);
        if ($related !== []) {
            $excerpt['related'] = $related;
        }
        return $excerpt;
    }
}

if (!function_exists('patcherly_enrich_ingest_payload_with_file_context')) {
    /**
     * Attach ingest_file_context to a connector ingest payload when readable.
     *
     * @param array<string,mixed> $payload
     * @return array<string,mixed>
     */
    function patcherly_enrich_ingest_payload_with_file_context(
        array $payload,
        string $log_line,
        string $capture_source = 'log_monitor',
        ?string $file_path = null,
        ?int $line_number = null
    ): array {
        $ctx = patcherly_build_ingest_file_context(
            $log_line,
            $capture_source,
            $file_path,
            $line_number,
            // A script's bug is often far from the line that throws, and scripts are short: send it whole.
            $capture_source === 'browser' ? PATCHERLY_FILE_CONTEXT_MAX_LINES : PATCHERLY_FILE_CONTEXT_LINES
        );
        if ($ctx !== null) {
            $payload['ingest_file_context'] = $ctx;
        }
        return $payload;
    }
}
