<?php
/**
 * A refused refresh token is not sent again for an hour; a new pairing is used at once.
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

check(!patcherly_oauth_hold(null), 'no token is never on hold');
check(!patcherly_oauth_hold('old'), 'not on hold before a refusal');
patcherly_oauth_hold('old', true);
check(patcherly_oauth_hold('old'), 'refused token is on hold');
check(!patcherly_oauth_hold('new'), 'a new pairing is not on hold');

foreach ([[1, 1], [4, 4], [50, 5], [null, 3], ['x', 3]] as [$sent, $expected]) {
    check(patcherly_oauth_local_refresh_retries(['local_refresh_retries' => $sent]) === $expected, 'tries follow the number sent with the token');
}

$agent = (string) file_get_contents(__DIR__ . '/../patcherly_agent.php');
check(substr_count($agent, "if (!isset(\$headers['Authorization'])) return") === 2, 'signed senders must not send without credentials');
check(strpos($agent, "'site_disabled'") !== false, 'lifecycle poll must react to a disabled site');

echo "php oauth_hold_test.php: OK\n";
