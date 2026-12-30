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

// A name missing in a browser: the PHP code that loads the scripts goes first. Not for other errors.
function get_stylesheet_directory() { return WP_CONTENT_DIR . '/themes/child'; }
function get_template_directory() { return WP_CONTENT_DIR . '/themes/parent'; }
$put = static function (string $rel, string $body): string {
    $file = WP_CONTENT_DIR . '/' . $rel;
    @mkdir(dirname($file), 0777, true);
    file_put_contents($file, $body);
    return str_replace('\\', '/', $file);
};
$tabs = $put('plugins/demo/js/tabs.js', "tabs();\n");
$main = $put('plugins/demo/js/main.js', "new Swiper();\n");
$put('plugins/demo/js/other/main.js', "x();\n");
$put('plugins/demo/a-readme.php', "<?php\n/**\n * js/main.js is the script of the slider.\n */\n");
$put('plugins/demo/admin.php', "<?php\nwp_enqueue_script('a', plugins_url('other/main.js', __FILE__));\n");
$put('plugins/demo/vendor/x/load.php', "<?php\nwp_enqueue_script('v', 'js/main.js');\n");
$assets = $put('plugins/demo/inc/assets.php', "<?php\n\nwp_enqueue_script('demo', plugins_url('js/main.js', __FILE__));\n");
$theme = $put('themes/parent/functions.php', "<?php\nwp_enqueue_script('swiper', 'https://cdn.test/swiper@11/swiper-bundle.min.js');\n");
$put('themes/unused/functions.php', "<?php\nwp_enqueue_script('swiper', 'swiper.js');\n");
$frames = "\n    at a ({$main}:1:5)\n    at b ({$tabs}:1:1)";
$related = static function (string $message) use ($frames): array {
    $ctx = patcherly_build_ingest_file_context("Uncaught ReferenceError: {$message}{$frames}", 'browser');
    return array_map(static function (array $r): array { return [$r['file_path'], $r['line_number']]; }, $ctx['related'] ?? []);
};
$expected = [
    'Swiper is not defined'          => [[$theme, 2], [$assets, 3]], // the library, then the script
    "Can't find variable: Swiper"    => [[$theme, 2], [$assets, 3]],
    '$(...).tooltip is not a function' => [[$assets, 3], [$tabs, 1]],  // no line for the library
    'jQuery is not defined'          => [[$assets, 3], [$tabs, 1]],
    "Swiper is not defined\nMissing on this page: Swiper. Scripts that did not load: cdn.test/npm/swiper@11/swiper-bundle.min.js"
        => [[$theme, 2], [$assets, 3]],
    "x is null, not the name of a script" => [[$tabs, 1]],
];
foreach ($expected as $message => $files) {
    if ($related($message) !== $files) {
        fc_fail("PHP code behind \"{$message}\": " . json_encode($related($message)));
    }
}
$transients = [];
patcherly_allow_stack_files_for_error('err6', "Uncaught ReferenceError: Swiper is not defined{$frames}");
if (!patcherly_file_context_path_allowed_for_error('err6', $theme)) {
    fc_fail('the code that loads the scripts must stay readable after the local list expired');
}
if (patcherly_file_context_path_allowed_for_error('err6', WP_CONTENT_DIR . '/themes/unused/functions.php')) {
    fc_fail('another theme must stay denied');
}

echo "OK: file-content error-scope helpers\n";
exit(0);
