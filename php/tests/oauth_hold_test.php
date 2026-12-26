<?php
/**
 * The API says stop: no more calls, also after a restart, until the site is paired again.
 *
 * Run: php connectors/php/tests/oauth_hold_test.php
 */
require_once __DIR__ . '/../oauth_client.php';

function check(bool $ok, string $msg): void {
    if (!$ok) {
        fwrite(STDERR, "FAIL: {$msg}\n");
        exit(1);
    }
}

$file = tempnam(sys_get_temp_dir(), 'patcherly_hold_');
$store = new PatcherlyCredentialStore($file);
$old = ['access_token' => 'a', 'refresh_token' => 'old', 'expires_at' => '2099-01-01T00:00:00Z'];
$store->save($old);

check(!patcherly_oauth_on_hold([]), 'no token is never on hold');
check(!patcherly_oauth_on_hold($old), 'not on hold before a refusal');
patcherly_oauth_stop_calls($store, 'old', 'enable');
check(patcherly_oauth_on_hold($old), 'disabled site is on hold');
check(empty($store->load()['pairing_ended']), 'a disabled site is checked again after a restart');
check(!patcherly_oauth_on_hold(['refresh_token' => 'new']), 'a new pairing is not on hold');

patcherly_oauth_stop_calls($store, 'old', 'pairing');
patcherly_oauth_on_hold(['refresh_token' => 'x'], true); // forget the hold in memory, as a restart does
check(patcherly_oauth_on_hold($store->load()), 'a disconnected site stays stopped after a restart');
try {
    patcherly_oauth_ensure_fresh_token('http://127.0.0.1:1', 'c', $store);
    check(false, 'no token for a disconnected site');
} catch (RuntimeException $e) {
    check(strpos($e->getMessage(), 'stopped') !== false, 'says that calls are stopped');
}

$store->save(['refresh_token' => 'new']);
patcherly_oauth_stop_calls($store, 'old', 'pairing');
check(empty($store->load()['pairing_ended']), 'an answer about an older token keeps the new pairing');
unlink($file);

foreach ([[1, 1], [4, 4], [50, 5], [null, 3], ['x', 3]] as [$sent, $expected]) {
    check(patcherly_oauth_local_refresh_retries(['local_refresh_retries' => $sent]) === $expected, 'tries follow the number sent with the token');
}

$agent = (string) file_get_contents(__DIR__ . '/../patcherly_agent.php');
check(substr_count($agent, "if (!isset(\$headers['Authorization'])) return") === 2, 'signed senders must not send without credentials');
check(strpos($agent, "'site_disabled'") !== false, 'lifecycle poll must react to a stopped site');

echo "php oauth_hold_test.php: OK\n";
