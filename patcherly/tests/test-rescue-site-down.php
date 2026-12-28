<?php
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals,WordPress.WP.AlternativeFunctions,WordPress.Security.EscapeOutput -- dev-only test scaffolding.

/**
 * A plugin that fails while it loads takes the whole site down: WordPress stops before
 * pluggable.php and before admin-ajax. Rescue must still send the error with readable
 * tokens, and answer the ping of the dashboard that applies or rolls back.
 *
 * Usage: php connectors/patcherly/tests/test-rescue-site-down.php
 */

$tmp = sys_get_temp_dir() . '/patcherly-site-down-' . bin2hex(random_bytes(4));
mkdir("$tmp/wp-includes", 0700, true);
mkdir("$tmp/uploads", 0700, true);
file_put_contents("$tmp/wp-includes/pluggable.php", '<?php function wp_salt($scheme = "") { return "salt-" . $scheme; }');
define('ABSPATH', "$tmp/");
define('WPINC', 'wp-includes');
define('MINUTE_IN_SECONDS', 60);
define('HOUR_IN_SECONDS', 3600);
define('DAY_IN_SECONDS', 86400);
define('WP_CONTENT_DIR', $tmp);
define('PATCHERLY_RESCUE_TEST_LOG', "$tmp/uploads/patcherly/emergency.log");

$key = hash('sha256', 'salt-secure_auth' . 'nonce', true);
$seal = static function (string $text) use ($key): string {
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return 'pcx1:' . base64_encode($nonce . sodium_crypto_secretbox($text, $nonce, $key));
};
$GLOBALS['__opts'] = [
    'patcherly_plugin_root' => dirname(__DIR__) . '/',
    'patcherly_server_url' => 'https://api.example.com',
    'patcherly_oauth_install_nonce' => 'nonce',
    'patcherly_oauth_access_token' => $seal('readable-token'),
    'patcherly_oauth_hmac_secret' => $seal('secret'),
    'patcherly_oauth_target_id' => '4',
    'patcherly_oauth_tenant_id' => '1',
];
$GLOBALS['__sent'] = [];
$GLOBALS['__code'] = (int) ($argv[1] ?? 201);

function get_option($k, $d = false) { return $GLOBALS['__opts'][$k] ?? $d; }
function update_option($k, $v, $a = true) { $GLOBALS['__opts'][$k] = $v; return true; }
function delete_option($k) { unset($GLOBALS['__opts'][$k]); return true; }
function get_transient($k) { return false; }
function set_transient($k, $v, $t = 0) { return true; }
function delete_transient($k) { return true; }
function add_action(...$a) {}
function add_filter(...$a) {}
function apply_filters($tag, $value) { return $value; }
function is_multisite() { return false; }
function trailingslashit($s) { return rtrim($s, '/\\') . '/'; }
function wp_mkdir_p($d) { return is_dir($d) || mkdir($d, 0700, true); }
function wp_upload_dir($t = null, $c = true) { return ['basedir' => ABSPATH . 'uploads', 'baseurl' => 'https://example.com/uploads']; }
function wp_json_encode($v, $f = 0) { return json_encode($v, $f); }
function wp_unslash($v) { return $v; }
function sanitize_text_field($v) { return trim((string) $v); }
function esc_html($s) { return $s; }
function home_url($p = '') { return 'https://example.com' . $p; }
function is_wp_error($r) { return false; }
function wp_remote_retrieve_response_code($r) { return $GLOBALS['__code']; }
function wp_remote_retrieve_body($r) { return '{}'; }
function wp_remote_retrieve_header($r, $h) { return ''; }
function wp_remote_post($url, $args) { $GLOBALS['__sent'][] = [$url, $args]; return []; }
function wp_remote_get($url, $args) { $GLOBALS['__sent'][] = [$url, $args]; return []; }

require dirname(__DIR__) . '/includes/api_paths.php';
$ts = (string) time();
$_GET['action'] = 'patcherly_rescue_poll';
$_SERVER['HTTP_X_PATCHERLY_TIMESTAMP'] = $ts;
$_SERVER['HTTP_X_PATCHERLY_SIGNATURE'] = hash_hmac('sha256', "POST\n" . PatcherlyApiPaths::CONNECTOR_CONTRACT_RESCUE_POLL . "\n{$ts}\n", 'secret');

require dirname(__DIR__) . '/rescue/patcherly-rescue.php';

register_shutdown_function(static function () {
    $errors = [];
    $ingest = array_values(array_filter($GLOBALS['__sent'], static fn($call) => str_ends_with($call[0], '/errors/ingest')));
    if ($ingest === [] || ($ingest[0][1]['headers']['Authorization'] ?? '') !== 'Bearer readable-token') {
        $errors[] = 'the error must be sent with the decrypted token';
    }
    $state = json_decode((string) @file_get_contents(ABSPATH . 'uploads/patcherly/rescue-state.json'), true);
    if (empty($state['last_rescue_poll_at'])) {
        $errors[] = 'the ping must be answered after the fatal';
    }
    $kept = (string) @file_get_contents(PATCHERLY_RESCUE_TEST_LOG);
    if ($GLOBALS['__code'] === 201 ? $kept !== '' : !str_ends_with($kept, "\n")) {
        $errors[] = 'the emergency log keeps only what could not be sent, one line each';
    }
    if ($errors !== []) {
        fwrite(STDERR, 'FAIL (API answers ' . $GLOBALS['__code'] . '): ' . implode('; ', $errors) . "\n");
        exit(1);
    }
    if ($GLOBALS['__code'] === 201) {
        passthru(escapeshellarg(PHP_BINARY) . ' -d display_errors=0 -d log_errors=0 ' . escapeshellarg(__FILE__) . ' 503', $code);
        exit($code);
    }
    echo "test-rescue-site-down.php: OK\n";
    exit(0);
});
ini_set('display_errors', '0');
ini_set('log_errors', '0');
trigger_error('a plugin failed while loading', E_USER_ERROR);
