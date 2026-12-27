<?php
/**
 * Fixed English texts from the API and the apply code are translated when shown in wp-admin.
 *
 * Run: php connectors/patcherly/tests/test-api-messages.php
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}
define('ABSPATH', __DIR__);

function __(string $text, string $domain = 'default'): string {
    return '[' . $text . ']';
}

require dirname(__DIR__) . '/includes/admin/api_messages.php';

function api_messages_same(string $case, $expected, $actual): void {
    if ($expected !== $actual) {
        fwrite(STDERR, "FAIL {$case}: expected " . var_export($expected, true) . ', got ' . var_export($actual, true) . "\n");
        exit(1);
    }
}

api_messages_same('exact text', '[Error not found]', patcherly_translate_api_message('Error not found'));
api_messages_same('unknown text stays', 'Something else', patcherly_translate_api_message('Something else'));
api_messages_same('empty text stays', '', patcherly_translate_api_message(''));
api_messages_same(
    'value kept',
    '[Unsupported patch format: 100% new]',
    patcherly_translate_api_message('Unsupported patch format: 100% new')
);
api_messages_same(
    'message inside a message',
    '[Failed to apply patch to wp-content/a.php: [Cannot read file]]',
    patcherly_translate_api_message('Failed to apply patch to wp-content/a.php: Cannot read file')
);
api_messages_same(
    'only display fields, at any depth; the logged text is not touched',
    ['items' => [['message' => 'Error not found', 'apply_failure' => ['what' => '[The file was locked by another patch.]', 'code' => 'Write failed']]], 'n' => 1],
    patcherly_translate_api_payload(
        ['items' => [['message' => 'Error not found', 'apply_failure' => ['what' => 'The file was locked by another patch.', 'code' => 'Write failed']]], 'n' => 1]
    )
);

echo "OK test-api-messages.php\n";
