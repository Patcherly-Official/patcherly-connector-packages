<?php
declare(strict_types=1);
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals,WordPress.WP.AlternativeFunctions,WordPress.WP.GlobalVariablesOverride -- dev-only test with WordPress stubs.
/**
 * Browser JavaScript errors: injected Chrome / Firefox / Safari reports, forged reports and limits.
 *
 * Run: php connectors/patcherly/tests/browser_errors_test.php
 */

$root = str_replace('\\', '/', sys_get_temp_dir()) . '/patcherly_browser_errors_' . getmypid();
define('ABSPATH', $root . '/');
define('WP_CONTENT_DIR', $root . '/wp-content');
define('WP_PLUGIN_DIR', $root . '/wp-content/plugins');
define('DAY_IN_SECONDS', 86400);
define('HOUR_IN_SECONDS', 3600);
define('WPINC', 'wp-includes');

$transients = [];
$options = [];
$actions = [];
$salt = 0;
function wp_salt($scheme = 'auth') { global $salt; return "test-salt-{$salt}-{$scheme}"; }
function wp_parse_url($url, $component = -1) { return parse_url($url, $component); }
function wp_check_invalid_utf8($text, $strip = false) { return preg_match('//u', $text) ? $text : ''; }
function wp_unslash($v) { return $v; }
function sanitize_text_field($v) { return trim((string) $v); }
function home_url() { return 'https://shop.test'; }
function content_url() { return 'https://shop.test/wp-content'; }
function plugins_url() { return 'https://shop.test/wp-content/plugins'; }
function includes_url() { return 'https://shop.test/wp-includes/'; }
function get_option($k, $d = false) { global $options; return $options[$k] ?? $d; }
function update_option($k, $v) { global $options; $options[$k] = $v; return true; }
function do_action($hook) { global $actions; $actions[] = $hook; }
function wp_mkdir_p($dir) { return is_dir($dir) || mkdir($dir, 0777, true); }
function rocket_clean_domain() { global $actions; $actions[] = 'rocket'; }
function wp_cache_clear_cache() { throw new RuntimeException('broken cache plugin'); }
final class WpeCommon { public static function purge_varnish_cache() { global $actions; $actions[] = 'wpe'; } }
function get_transient($k) { global $transients; return $transients[$k] ?? false; }
function set_transient($k, $v, $ttl) { global $transients; $transients[$k] = $v; return true; }

require_once dirname(__DIR__) . '/includes/monitoring/path_extract.php';
require_once dirname(__DIR__) . '/includes/boot/filesystem_helpers.php';
require_once dirname(__DIR__) . '/includes/monitoring/browser_errors.php';

$failures = 0;
function check(string $label, bool $ok): void {
    global $failures;
    if (!$ok) {
        $failures++;
        fwrite(STDERR, "FAIL: {$label}\n");
    }
}
function put(string $rel, string $body): string {
    $file = WP_CONTENT_DIR . '/' . $rel;
    if (!is_dir(dirname($file))) { mkdir(dirname($file), 0777, true); }
    file_put_contents($file, $body);
    return $file;
}

$cart = put('plugins/shop/js/cart.js', "function total(cart) {\n  return cart.items.length;\n}\ntotal();\n");
$menu = put('themes/store/menu.js', "document.querySelector('#nope').focus();\n");
put('plugins/shop/js/bundle.js', str_repeat('var a=1;', 400) . "\n");
put('plugins/shop/js/cart.min.js', "function t(c){return c.items}\n");
put('plugins/patcherly/assets/js/own.js', "boom();\n");
put('uploads/up.js', "boom();\n");
put('plugins/shop/secret.php', "<?php // secret\n");

$coupon = put('plugins/shop/js/coupon.js', "function apply(code) {\n  return code.trim();\n}\n");
mkdir(ABSPATH . 'wp-includes/js/jquery', 0777, true);
file_put_contents(ABSPATH . 'wp-includes/js/jquery/jquery.min.js', "!function(){}();\n");

$js = 'https://shop.test/wp-content/plugins/shop/js/cart.js';
/** What the page script sends: a checksum of each script, by its address in the stack. */
$checksums = static function (array $report): string {
    $files = [];
    preg_match_all('~https?://[^\s()]+?(?=:\d+:\d+)~', $report['stack'] . "\n" . $report['url'] . ':1:1', $m);
    foreach ($m[0] as $url) {
        $file = ABSPATH . ltrim(rawurldecode((string) parse_url($url, PHP_URL_PATH)), '/');
        if (is_file($file)) { $files[$url] = hash_file('crc32b', $file); }
    }
    return (string) json_encode($files);
};
$report = static function (array $over) use ($js, $checksums): ?array {
    $report = $over + [
        'name' => 'TypeError', 'message' => "Cannot read properties of undefined (reading 'items')",
        'stack' => '', 'url' => $js, 'line' => '2', 'column' => '15',
    ];
    $text = array_map(static function ($v) { return is_string($v) ? $v : ''; }, $report);
    return patcherly_browser_error_to_log_line($report + ['files' => $checksums($text)]);
};

// Real stack shapes of the same error.
$chrome = "TypeError: Cannot read properties of undefined (reading 'items')\n    at total ({$js}?ver=1.2:2:15)\n    at {$js}?ver=1.2:4:1";
$firefox = "total@{$js}?ver=1.2:2:10\n@{$js}?ver=1.2:4:1\n";
$safari = "total@{$js}:2:14\nglobal code@{$js}:4:6";
foreach (['chrome' => $chrome, 'firefox' => $firefox, 'safari' => $safari] as $browser => $stack) {
    $got = $report(['stack' => $stack]);
    check("{$browser} stack maps to the file on disk", $got !== null && $got['file'] === $cart && $got['line'] === 2);
}
check('log line reads like the console', strpos((string) $report(['stack' => $chrome])['log_line'], "Uncaught TypeError: Cannot read properties of undefined (reading 'items')\n    at total ({$cart}:2:15)") === 0);

// The error is thrown in core or a library: the plugin frame that called it is the one to fix.
$got = $report(['stack' => "TypeError: x\n    at jQuery.fn.init (https://shop.test/wp-includes/js/jquery/jquery.min.js:2:100)\n    at total ({$js}:2:3)"]);
check('library frame is named but never picked', $got !== null && $got['file'] === $cart
    && strpos($got['log_line'], 'at jQuery.fn.init [jquery.min.js]') !== false);

$got = $report(['name' => 'SyntaxError', 'message' => 'Unexpected token', 'stack' => 'SyntaxError: Unexpected token', 'url' => 'https://shop.test/wp-content/themes/store/menu.js', 'line' => '1', 'column' => '3']);
check('syntax error without frames uses the reported position', $got !== null && $got['file'] === $menu && $got['line'] === 1);

// Nothing we could fix, or not from this site.
$dropped = [
    'another domain'           => ['url' => 'https://evil.test/wp-content/plugins/shop/js/cart.js'],
    'missing file'             => ['url' => 'https://shop.test/wp-content/plugins/shop/js/none.js'],
    'line past the end'        => ['line' => '900'],
    'column past the end'      => ['column' => '900'],
    'line zero'                => ['line' => '0'],
    'compressed file'          => ['url' => 'https://shop.test/wp-content/plugins/shop/js/bundle.js', 'line' => '1', 'column' => '5'],
    'min.js'                   => ['url' => 'https://shop.test/wp-content/plugins/shop/js/cart.min.js', 'line' => '1', 'column' => '5'],
    'Patcherly itself'         => ['url' => 'https://shop.test/wp-content/plugins/patcherly/assets/js/own.js', 'line' => '1', 'column' => '1'],
    'uploads folder'           => ['url' => 'https://shop.test/wp-content/uploads/up.js', 'line' => '1', 'column' => '1'],
    'PHP file'                 => ['url' => 'https://shop.test/wp-content/plugins/shop/secret.php', 'line' => '1', 'column' => '1'],
    'folder escape'            => ['url' => 'https://shop.test/wp-content/plugins/shop/%2e%2e/shop/js/cart.js'],
    'inline page script'       => ['url' => 'https://shop.test/checkout/'],
    'browser extension'        => ['url' => 'chrome-extension://abc/content.js'],
    'path planted in message'  => ['message' => 'boom in /var/www/html/wp-config.php:1'],
    'Python-style planted path' => ['message' => 'File "/etc/passwd", line 1'],
    'array instead of text'    => ['url' => ['x'], 'stack' => ['y']],
];
foreach ($dropped as $label => $over) {
    check("dropped: {$label}", $report($over) === null);
}

$got = $report(['message' => "Load failed https://shop.test/order?email=a@b.test#x\n\x07next", 'name' => "Evil\nName"]);
check('query strings, control characters and odd names are removed', $got !== null
    && strtok($got['log_line'], "\n") === 'Uncaught Error: Load failed https://shop.test/order next');
$got = $report(['stack' => "in /etc/x.js:1 @{$js}:2:3"]);
check('function name cannot carry a path', $got !== null && $got['file'] === $cart);

// Token.
$today = intdiv(time(), DAY_IN_SECONDS);
check('token of today', patcherly_browser_error_token_valid(patcherly_browser_error_token()));
check('token of a cached page', patcherly_browser_error_token_valid(patcherly_browser_error_token($today - 7)));
check('token too old', !patcherly_browser_error_token_valid(patcherly_browser_error_token($today - 8)));
check('token from the future', !patcherly_browser_error_token_valid(patcherly_browser_error_token($today + 1)));
check('made-up token', !patcherly_browser_error_token_valid($today . '.' . str_repeat('a', 64)));
check('empty token', !patcherly_browser_error_token_valid(''));

// A signature can start like an exponent, "20813.5e1...": still a valid token.
while (!preg_match('/\.\d+e\d/', patcherly_browser_error_token())) { $salt++; }
check('token that looks like a number', patcherly_browser_error_token_valid(patcherly_browser_error_token()));

// Limits.
check('first report counts', patcherly_browser_error_within_limits('a.js:1', '1.1.1.1'));
$before = $transients;
check('same place again is dropped', !patcherly_browser_error_within_limits('a.js:1', '2.2.2.2'));
check('a dropped report writes nothing', $before === $transients);
check('no visitor address is stored', strpos(json_encode($transients), '1.1.1.1') === false);
$accepted = 1;
for ($i = 2; $i <= 50; $i++) { $accepted += (int) patcherly_browser_error_within_limits("a.js:{$i}", '1.1.1.1'); }
check('one visitor is capped', $accepted === PATCHERLY_BROWSER_ERRORS_PER_VISITOR);
for ($i = 1; $i <= 200; $i++) { $accepted += (int) patcherly_browser_error_within_limits("b.js:{$i}", "10.0.0.{$i}"); }
check('the site is capped', $accepted === PATCHERLY_BROWSER_ERRORS_PER_HOUR);
$transients['patcherly_browser_errors']['until'] = time() - 1;
check('the next hour starts fresh', patcherly_browser_error_within_limits('a.js:1', '1.1.1.1'));

// Only the copy that is on disk counts.
$couponUrl = 'https://shop.test/wp-content/plugins/shop/js/coupon.js';
$two = "TypeError: x\n    at apply ({$couponUrl}?ver=1:2:15)\n    at total ({$js}?ver=1:2:3)";
$sum = static function (string $file): string { return hash_file('crc32b', $file); };
$got = $report(['stack' => $two]);
check('both files of a stack are named, the first one is picked', $got !== null && $got['file'] === $coupon
    && strpos($got['log_line'], "at total ({$cart}:2:3)") !== false);
check('an old copy is dropped, also when the position fits another file of the stack',
    $report(['stack' => $two, 'files' => json_encode(["{$couponUrl}?ver=1" => '00000000', "{$js}?ver=1" => $sum($cart)])]) === null);
check('an old copy further down is dropped too',
    $report(['stack' => $two, 'files' => json_encode(["{$couponUrl}?ver=1" => $sum($coupon), "{$js}?ver=1" => '00000000'])]) === null);
foreach (['', '[]', '"x"', '{broken', json_encode(["{$js}?ver=1" => $sum($cart)])] as $files) {
    check("no checksum for the first file: dropped ({$files})", $report(['stack' => $two, 'files' => $files]) === null);
}
$got = $report(['stack' => $two, 'files' => json_encode(["{$couponUrl}?ver=1" => $sum($coupon)])]);
check('no checksum for a later file: named without its path', $got !== null && strpos($got['log_line'], 'at total [cart.js]') !== false);

// A script that did not load.
$notDefined = ['name' => 'ReferenceError', 'message' => 'jQuery is not defined'];
$cdn = 'https://code.jquery.com/jquery-3.7.1.min.js';
$got = $report($notDefined + ['failed' => $cdn]);
check('the script that did not load is named under the message', $got !== null && strpos($got['log_line'],
    "Uncaught ReferenceError: jQuery is not defined\nMissing on this page: jQuery. Scripts that did not load: code.jquery.com/jquery-3.7.1.min.js\n    at ") === 0
    && $got['key'] === 'missing:jQuery' && $got['file'] === $cart);
foreach (["Can't find variable: jQuery" => 'jQuery', '$(...).slick is not a function' => '$(...).slick',
    "$(\u{2026}).slick is not a function. (In '$(\u{2026}).slick()', '$(\u{2026}).slick' is undefined)" => '$(...).slick'] as $message => $name) {
    $got = $report(['message' => $message, 'failed' => $cdn]);
    check("missing name in: {$message}", $got !== null && $got['key'] === 'missing:' . $name);
}
foreach (["Cannot read properties of undefined (reading 'items')", 'undefined is not a function', 'cart is not iterable'] as $message) {
    $got = $report(['message' => $message, 'failed' => $cdn]);
    check("not about a missing name: {$message}", $got !== null && $got['key'] === "{$cart}:2" && strpos($got['log_line'], 'did not load') === false);
}
check('nothing failed: named by file and line', ($report($notDefined)['key'] ?? '') === "{$cart}:2");
check('own script that is on disk: a visitor\'s connection, dropped',
    $report($notDefined + ['failed' => 'https://shop.test/wp-includes/js/jquery/jquery.min.js']) === null);
$got = $report($notDefined + ['failed' => 'https://shop.test/wp-content/cache/min/gone.js']);
check('own script that is gone: named', $got !== null && strpos($got['log_line'], 'shop.test/wp-content/cache/min/gone.js') !== false);
$got = $report($notDefined + ['failed' => "https://a.test/x.js?email=a@b.test\nnot a url\njavascript:alert(1)\nhttps://b.test/ in /etc/x.php:1\nhttps://c.test/npm/c@11/c.js\nhttps://d.test/d.js"]);
check('planted text in the list is cleaned and capped', $got !== null && $got['file'] === $cart
    && strpos($got['log_line'], 'did not load: a.test/x.js, b.test/in/etc/x.php1, c.test/npm/c@11/c.js' . "\n") !== false);

// A fixed script gets a new address, whatever the reports do.
$options = [];
$list = static function (): array { return array_keys((array) get_option('patcherly_browser_error_files', [])); };
patcherly_follow_script($cart, false);
check('a reported script is followed', $list() === [patcherly_script_key($cart)] && !isset($options['patcherly_purge_page_cache']));
check('writing a script follows it', patcherly_write_file_contents($coupon, "function apply(code) {\n  return (code || '').trim();\n}\n")
    && $list() === [patcherly_script_key($cart), patcherly_script_key($coupon)] && $options['patcherly_purge_page_cache'] === '1');
$options = [];
foreach (['plugins/shop/a.php', 'plugins/shop/js/cart.min.js', 'uploads/up.js', 'plugins/patcherly/assets/js/own.js'] as $other) {
    patcherly_write_file_contents(WP_CONTENT_DIR . '/' . $other, "x();\n");
}
check('other files are not', $options === []);
for ($i = 0; $i < 300; $i++) { patcherly_follow_script("/x/wp-content/plugins/a/{$i}.js", false); }
check('reports fill the list up to its limit', count($list()) === 200 && !in_array('/x/wp-content/plugins/a/200.js', $list(), true));
patcherly_follow_script($cart, true);
patcherly_follow_script('/x/wp-content/plugins/a/new.js', false);
check('a fixed script always gets a place', count($list()) === 200 && in_array(patcherly_script_key($cart), $list(), true)
    && !in_array('/x/wp-content/plugins/a/new.js', $list(), true));
patcherly_purge_page_cache();
check('page caches are emptied, one broken cache plugin does not stop the rest',
    $actions === ['rocket', 'wpe', 'cache_enabler_clear_complete_cache', 'litespeed_purge_all', 'breeze_clear_all_cache', 'rt_nginx_helper_purge_all']);

// Wiring in the plugin.
$plugin = (string) file_get_contents(dirname(__DIR__) . '/patcherly.php');
check('on by default', (bool) preg_match("/OPTION_BROWSER_ERRORS,[^;]*'default'\s*=>\s*'1'/", $plugin)
    && strpos($plugin, "get_option(self::OPTION_BROWSER_ERRORS, '1') === '1' && patcherly_oauth_is_paired()") !== false);
check('can be switched off in Settings', strpos($plugin, 'update_option(self::OPTION_BROWSER_ERRORS, $browser_errors)') !== false);
$handler = (string) strstr($plugin, 'public function ajax_browser_error_nopriv');
$handler = substr($handler, 0, (int) strpos($handler, 'exit;'));
foreach (['self::browser_errors_enabled()', 'PATCHERLY_BROWSER_ERROR_MAX_BYTES', 'patcherly_browser_error_token_valid', 'patcherly_should_skip_new_error_ingest'] as $gate) {
    check("endpoint checks {$gate} before it reads the report", strpos($handler, $gate) !== false && strpos($handler, $gate) < strpos($handler, 'accept_browser_error'));
}

$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname()); }
rmdir($root);

if ($failures > 0) { exit(1); }
echo "browser_errors_test.php: OK\n";
