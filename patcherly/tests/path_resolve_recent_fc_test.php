<?php
declare(strict_types=1);
/**
 * Basename-only diffs resolve via patcherly_recent_fc_paths (WP boom7).
 *
 * Run: php connectors/patcherly/tests/path_resolve_recent_fc_test.php
 */
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') {
    exit;
}

$fail = 0;
function assert_eq($got, $want, string $msg): void {
    global $fail;
    if ($got === $want) {
        echo "  OK  {$msg}\n";
        return;
    }
    $fail++;
    fwrite(STDERR, "FAIL: {$msg} got=" . var_export($got, true) . " want=" . var_export($want, true) . "\n");
}

if (!defined('ABSPATH')) {
    define('ABSPATH', sys_get_temp_dir() . '/patcherly_path_resolve_abspath/');
}
if (!defined('WP_CONTENT_DIR')) {
    define('WP_CONTENT_DIR', ABSPATH . 'wp-content');
}

$demo = WP_CONTENT_DIR . '/patcherly-demo';
@mkdir($demo, 0777, true);
$helpers = $demo . '/helpers.php';
$logic = $demo . '/logic.php';
file_put_contents($helpers, "<?php\n");
file_put_contents($logic, "<?php\n");

$transients = [];
if (!function_exists('get_transient')) {
    function get_transient($key) {
        global $transients;
        return $transients[$key] ?? false;
    }
}
if (!function_exists('set_transient')) {
    function set_transient($key, $value, $ttl = 0) {
        global $transients;
        $transients[$key] = $value;
        return true;
    }
}
if (!function_exists('trailingslashit')) {
    function trailingslashit($p) {
        return rtrim((string) $p, '/\\') . '/';
    }
}
if (!function_exists('get_theme_roots')) {
    function get_theme_roots() {
        return '/themes';
    }
}

require_once dirname(__DIR__) . '/includes/monitoring/path_resolve.php';

// Seed recent map like file_context_reader (lowercase realpath keys).
$recent_key = strtolower(str_replace('\\', '/', realpath($helpers) ?: $helpers));
set_transient('patcherly_recent_fc_paths', [$recent_key => time()], 3600);

$resolved = patcherly_resolve_patch_target('helpers.php');
assert_eq(
    strtolower(str_replace('\\', '/', $resolved)),
    strtolower(str_replace('\\', '/', realpath($helpers) ?: $helpers)),
    'basename helpers.php resolves via recent_fc_paths'
);

$resolved_logic_miss = patcherly_resolve_patch_target_from_recent_fc('logic.php');
assert_eq($resolved_logic_miss, '', 'logic.php not in recent map → empty from_recent helper');

$key_logic = strtolower(str_replace('\\', '/', realpath($logic) ?: $logic));
set_transient('patcherly_recent_fc_paths', [$recent_key => time(), $key_logic => time()], 3600);
$resolved_logic = patcherly_resolve_patch_target('logic.php');
assert_eq(
    strtolower(str_replace('\\', '/', $resolved_logic)),
    strtolower(str_replace('\\', '/', realpath($logic) ?: $logic)),
    'basename logic.php resolves after seeding recent_fc_paths'
);

// Exclude patterns: folders match on whole names, so plugins/shop/ leaves plugins/shop-extra/ alone.
foreach ([
    ['wp-content/plugins/shop/', '/srv/wp-content/plugins/shop/a.php', true],
    ['wp-content/plugins/shop/', '/srv/wp-content/plugins/shop-extra/a.php', false],
    ['**/vendor/**', '/srv/wp-content/plugins/x/vendor/a.php', true],
    ['wp-content/*.php', 'wp-content/plugins/a.php', false],
    ['/srv/wp-content/*/a.tmp', '/srv/wp-content/cache/a.tmp', true],
    ['patcherly_queue.jsonl', '/srv/wp-content/uploads/patcherly_queue.jsonl', true],
    ['', '/srv/a.php', false],
] as [$pattern, $path, $expected]) {
    if (patcherly_path_matches_exclude_patterns($path, [$pattern]) !== $expected) {
        fwrite(STDERR, "FAIL: exclude pattern '{$pattern}' for {$path}\n");
        exit(1);
    }
}

echo $fail === 0 ? "OK: path_resolve_recent_fc_test.php\n" : "FAIL: {$fail}\n";
exit($fail === 0 ? 0 : 1);
