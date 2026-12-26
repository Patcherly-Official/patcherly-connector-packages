<?php
/**
 * Unit-ish test: error-scoped file-content allowance helpers.
 *
 * Run: php connectors/patcherly/tests/test-file-content-error-scope.php
 */
declare(strict_types=1);

if (!defined('ABSPATH')) {
    define('ABSPATH', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'patcherly_fc_test' . DIRECTORY_SEPARATOR);
}
if (!defined('WP_CONTENT_DIR')) {
    define('WP_CONTENT_DIR', ABSPATH . 'wp-content');
}
if (!defined('DAY_IN_SECONDS')) {
    define('DAY_IN_SECONDS', 86400);
}

$transients = [];

if (!function_exists('get_transient')) {
    function get_transient($key) {
        global $transients;
        return $transients[$key] ?? false;
    }
}
if (!function_exists('set_transient')) {
    function set_transient($key, $value, $expiration = 0) {
        global $transients;
        $transients[$key] = $value;
        return true;
    }
}
if (!function_exists('sanitize_text_field')) {
    function sanitize_text_field($str) {
        return is_string($str) ? trim(strip_tags($str)) : '';
    }
}

require_once dirname(__DIR__) . '/includes/context/file_context_reader.php';

$root = rtrim(str_replace('\\', '/', ABSPATH), '/');
@mkdir(WP_CONTENT_DIR . '/plugins/demo', 0777, true);
$plugin_file = WP_CONTENT_DIR . '/plugins/demo/bad.php';
file_put_contents($plugin_file, "<?php\n");
$secret = ABSPATH . 'wp-config.php';
@mkdir(dirname($secret), 0777, true);
file_put_contents($secret, "<?php\n");

function fc_fail(string $msg): void {
    fwrite(STDERR, "FAIL: {$msg}\n");
    exit(1);
}

if (patcherly_file_context_path_allowed_for_error('', $plugin_file)) {
    fc_fail('empty error_id must deny');
}

if (patcherly_file_context_path_allowed_for_error('err1', $secret)) {
    fc_fail('ABSPATH secret must deny without prior remember');
}

if (patcherly_file_context_path_allowed_for_error('err1', $plugin_file)) {
    fc_fail('WP_CONTENT_DIR path must deny without register or recent ingest');
}

patcherly_register_file_context_allowance('err1', $plugin_file);
if (!patcherly_file_context_path_allowed_for_error('err1', $plugin_file)) {
    fc_fail('registered path should allow for that error_id');
}

patcherly_remember_file_context_path($plugin_file);
if (!patcherly_file_context_path_allowed_for_error('err2', $plugin_file)) {
    fc_fail('recent ingest path should allow for new error_id');
}

// Same-directory related_path (helpers next to primary extract / patch-candidate file).
$sibling = WP_CONTENT_DIR . '/plugins/demo/helpers.php';
file_put_contents($sibling, "<?php\nconst X = 1;\n");
if (!patcherly_file_context_path_allowed_for_error('err1', $sibling)) {
    fc_fail('same-directory sibling of registered path must be allowed');
}
$otherPlugin = WP_CONTENT_DIR . '/plugins/other/other.php';
@mkdir(dirname($otherPlugin), 0777, true);
file_put_contents($otherPlugin, "<?php\n");
if (patcherly_file_context_path_allowed_for_error('err1', $otherPlugin)) {
    fc_fail('different directory must remain denied');
}

// Other plugin/theme files of the stack trace go with the error, and may be read later. Others may not.
require_once dirname(__DIR__) . '/includes/monitoring/path_extract.php';
file_put_contents($secret, "<?php\n// one\n");
$log = "PHP Fatal error:  Uncaught Error: boom in {$plugin_file}:1\nStack trace:\n"
    . "#0 {$otherPlugin}(1): demo()\n#1 {$secret}(1): require_once()\n#2 {main}\n  thrown in {$plugin_file} on line 1";
$ctx = patcherly_build_ingest_file_context($log);
if (array_column($ctx['related'] ?? [], 'file_path') !== [$otherPlugin]) {
    fc_fail('related excerpts must be the other plugin files of the stack: ' . json_encode($ctx));
}
if (!patcherly_file_context_path_allowed_for_error('err3', $otherPlugin)) {
    fc_fail('plugin file named in the stack must be allowed');
}
if (patcherly_file_context_path_allowed_for_error('err3', $secret)) {
    fc_fail('wp-config.php must stay denied even when named in the stack');
}

// Local list expired or flushed: the stack trace Patcherly stored allows the same files again, and only those.
$transients = [];
if (patcherly_file_context_path_allowed_for_error('err4', $plugin_file)) {
    fc_fail('an empty list must deny');
}
patcherly_allow_stack_files_for_error('err4', $log);
foreach ([$plugin_file, $otherPlugin] as $stack_file) {
    if (!patcherly_file_context_path_allowed_for_error('err4', $stack_file)) {
        fc_fail('plugin file named in the stored stack must be allowed: ' . $stack_file);
    }
}
if (patcherly_file_context_path_allowed_for_error('err4', $secret)) {
    fc_fail('wp-config.php must stay denied even when the stored stack names it');
}
if (patcherly_file_context_path_allowed_for_error('err5', $plugin_file)) {
    fc_fail('the stored stack must allow files for its own error only');
}

echo "OK: file-content error-scope helpers\n";
exit(0);
