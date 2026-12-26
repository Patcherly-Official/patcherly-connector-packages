<?php
// Direct-access protection (WordPress.org Plugin Check requirement).
// Allow CLI invocation for the test runner; deny everything else.
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals,WordPress.WP.AlternativeFunctions,WordPress.Security.EscapeOutput -- dev-only test scaffolding; excluded from production distribution via .distignore.
/**
 * The API says stop: no more calls until the site is paired again, or enabled.
 *
 * Run: php connectors/patcherly/tests/test-stopped-calls.php
 */

define('ABSPATH', sys_get_temp_dir() . '/patcherly-stopped-calls-test/');
$GLOBALS['__opts'] = [];
$GLOBALS['__sent'] = [];
$GLOBALS['__answer'] = [400, []];
$GLOBALS['__filters'] = [];
function get_option($k, $d = false) { return $GLOBALS['__opts'][$k] ?? $d; }
function update_option($k, $v, $al = true) { $GLOBALS['__opts'][$k] = $v; return true; }
function delete_option($k) { unset($GLOBALS['__opts'][$k]); return true; }
function wp_salt($_s = '') { return 'unit-test-salt'; }
function esc_html($s) { return $s; }
function add_filter($tag, $fn, $prio = 10, $n = 1) { $GLOBALS['__filters'][$tag] = $fn; }
class WP_Error { public function get_error_message() { return 'stopped'; } }
function is_wp_error($r) { return $r instanceof WP_Error; }
function wp_remote_retrieve_response_code($r) { return $r[0]; }
function wp_remote_retrieve_body($r) { return json_encode($r[1]); }
/** Same order as WP_Http::request(): pre_http_request, the call, http_response. */
function wp_remote_post($url, $args) {
    $pre = $GLOBALS['__filters']['pre_http_request'](false, $args, $url);
    if ($pre !== false) { return $pre; }
    $GLOBALS['__sent'][] = $url;
    return $GLOBALS['__filters']['http_response']($GLOBALS['__answer'], $args, $url);
}

function check(bool $ok, string $msg): void {
    if (!$ok) { fwrite(STDERR, "FAIL: {$msg}\n"); exit(1); }
}
/** @return bool Whether the call left the site */
function sent(callable $call): bool {
    $GLOBALS['__sent'] = [];
    try { $call(); } catch (RuntimeException $e) { $GLOBALS['__error'] = $e; }
    return $GLOBALS['__sent'] !== [];
}

require_once dirname(__DIR__) . '/includes/oauth/oauth_client.php';

const API = 'https://api.example.com';
$pair = static function (string $n): void {
    patcherly_oauth_save_bundle(['access_token' => "access-$n", 'refresh_token' => "refresh-$n", 'hmac_secret' => 's']);
};
$signed = static function (string $access) {
    return static function () use ($access) {
        wp_remote_post(API . '/v1/errors', ['headers' => ['Authorization' => "Bearer $access", 'X-Patcherly-Signature' => 'x']]);
    };
};
$refresh = static function (string $token) {
    return static function () use ($token) { patcherly_oauth_refresh_token(API, 'patcherly', $token); };
};

// Disconnected or deleted: one call hears it, then nothing leaves the site.
$pair('1');
$GLOBALS['__answer'] = [401, ['detail' => 'site_disabled', 'resume' => 'pairing']];
check(sent($signed('access-1')), 'the first call goes out');
check(!sent($signed('access-1')) && !sent($refresh('refresh-1')), 'no call after the answer');
$GLOBALS['__opts']['patcherly_oauth_stopped']['until'] = 0;
$GLOBALS['__opts']['patcherly_oauth_refresh_failed_attempt_at'] = 1;
check(!sent($signed('access-1')) && !sent($refresh('refresh-1')), 'also not a day later');
check(patcherly_oauth_is_refresh_failed(), 'wp-admin shows that the site must reconnect');
check(sent(static function () { wp_remote_post(API . '/v1/oauth/device', ['headers' => ['User-Agent' => patcherly_oauth_user_agent()]]); }), 'pairing still works');
check(sent(static function () { wp_remote_post('https://other.example', ['headers' => ['Authorization' => 'Bearer z']]); }), 'calls of other plugins are left alone');

// Paired again: calls resume, and a late answer about the old token changes nothing.
$pair('2');
check(sent($signed('access-1')), 'a new pairing ends the stop');
check(patcherly_oauth_calls_stopped() === '', 'an answer about the old token does not stop the new pairing');

// Disabled: checked again after a day, without asking to reconnect.
$GLOBALS['__answer'] = [401, ['detail' => 'site_disabled', 'resume' => 'enable']];
sent($signed('access-2'));
check(!sent($signed('access-2')) && !sent($refresh('refresh-2')), 'no call while the site is disabled');
check(!patcherly_oauth_is_refresh_failed(), 'a disabled site keeps its pairing');
$GLOBALS['__opts']['patcherly_oauth_stopped']['until'] = time();
check(sent($signed('access-2')), 'checked again after a day');
patcherly_oauth_clear_refresh_failed();
check(sent($signed('access-2')), 'a ping from Patcherly ends the stop');

// Refused renewals.
$pair('3');
$GLOBALS['__answer'] = [400, ['error' => 'invalid_grant', 'error_description' => 'site_disabled', 'resume' => 'pairing']];
check(sent($refresh('refresh-3')) && !sent($refresh('refresh-3')), 'a refused renewal is final');
$pair('4');
sent($refresh('refresh-4'));
check($GLOBALS['__error']->refreshClass === 'auth_death_throttled', 'a deliberate disconnect is not reported back');
$pair('5');
$GLOBALS['__answer'] = [400, ['error' => 'invalid_grant', 'resume' => 'pairing']];
sent($refresh('refresh-5'));
check($GLOBALS['__error']->refreshClass === 'auth_death' && patcherly_oauth_calls_stopped() === 'pairing', 'an expired token is reported once');
$pair('6');
$GLOBALS['__answer'] = [400, ['error' => 'invalid_grant']];
sent($refresh('refresh-6'));
check(patcherly_oauth_calls_stopped() === '', 'an answer without resume keeps the daily retry');

// A signed call without a token cannot work, so it is not sent.
check(!sent(static function () { wp_remote_post(API . '/v1/errors', ['headers' => ['User-Agent' => patcherly_oauth_user_agent()]]); }), 'unsigned connector call');

echo "test-stopped-calls.php: OK\n";
