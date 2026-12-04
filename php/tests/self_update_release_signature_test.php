<?php
/**
 * Update intents must name our archive, be strictly newer and carry a valid release signature.
 * Usage: php connectors/php/tests/self_update_release_signature_test.php
 */

declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/SelfUpdate.php';

function fail(string $msg): void
{
    fwrite(STDERR, "FAIL: {$msg}\n");
    exit(1);
}

function assert_same($expected, $actual, string $label): void
{
    if ($expected !== $actual) {
        fail($label . ': expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

if (!function_exists('sodium_crypto_sign_verify_detached')) {
    echo "SKIP: ext-sodium not loaded (updates are refused with signature_unsupported)\n";
    exit(0);
}

// RFC 8032 test 1 key; signatures over "patcherly-connector-v1\n<type>\n2.14.0\n" . str_repeat('ab', 32).
const TEST_KEY = '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=';
const SIG = '+SR7vUWRczsuURQmG1g13B/uvxl25KXky37V0Pu69FfZWq4j1A39SCEYwIBp7qhdWKR2BmbM5ruC/HSJseXoDA==';
const PY_SIG = 'pdgakSuGKTSz7Ic4hyjN+CuYTu86f1xdncai0hGbisqJd/9lNq5eOsGPgV3VKjucV7BftJ5V4Tg3L6EnPJiMAg==';

function intent(array $over = []): array
{
    return array_merge([
        'desired_version' => '2.14.0',
        'sha256' => str_repeat('ab', 32),
        'artifact' => 'php-connector.zip',
        'reason' => 'auto',
        'signature' => SIG,
    ], $over);
}

function refusal(array $intent, string $current = '2.13.15'): ?string
{
    return PatcherlySelfUpdate::updateIntentRefusal($intent, $current, TEST_KEY);
}

assert_same(null, refusal(intent()), 'signed newer release');
assert_same('not_newer', refusal(intent(), '2.14.0'), 'same version');
assert_same('not_newer', refusal(intent(), '2.15.1'), 'downgrade');
assert_same('unsigned_release', refusal(intent(['signature' => ''])), 'unsigned');
assert_same('bad_signature', refusal(intent(['sha256' => str_repeat('cd', 32)])), 'tampered sha');
assert_same('bad_signature', refusal(intent(['desired_version' => '2.14.1'])), 'tampered version');
assert_same('bad_signature', refusal(intent(['signature' => PY_SIG])), 'other stack signature');
assert_same('bad_signature', refusal(intent(['signature' => 'not base64!'])), 'garbage signature');
assert_same('invalid_artifact', refusal(intent(['artifact' => 'nodejs-connector.tar.gz'])), 'other artifact');
assert_same('invalid_artifact', refusal(intent(['artifact' => '../php-connector.zip'])), 'traversal');
assert_same('invalid_version', refusal(intent(['desired_version' => 'latest'])), 'bad version');

$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'patcherly-upd-' . bin2hex(random_bytes(4));
mkdir($root, 0700, true);
file_put_contents($root . '/.patcherly_install_layout', "archive\n");
assert_same([false, 'not_newer', null], PatcherlySelfUpdate::applyArchiveUpdate(intent(), '2.14.0', $root), 'apply downgrade');
// Production key: the test signature does not verify, nothing is fetched.
assert_same([false, 'bad_signature', null], PatcherlySelfUpdate::applyArchiveUpdate(intent(), '2.13.15', $root), 'apply bad sig');
assert_same(false, file_exists($root . '/.patcherly_update_last_attempt'), 'no rate stamp');
@unlink($root . '/.patcherly_install_layout');
@rmdir($root);

echo "OK self_update_release_signature_test\n";
