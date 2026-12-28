<?php
/**
 * Shared connector contract (tests/fixtures/connector_contract.json), same cases as the
 * Node, WordPress and Python connectors.
 *
 * Run: php connectors/php/tests/connector_contract_test.php
 */
declare(strict_types=1);

$tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'patcherly-php-contract-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700, true);
$tmp = realpath($tmp);
putenv('PATCHERLY_TARGET_ROOTS=' . $tmp);

require_once dirname(__DIR__) . '/queue_manager.php';
require_once dirname(__DIR__) . '/patch_applicator.php';
require_once dirname(__DIR__) . '/sanitizer.php';
require_once dirname(__DIR__) . '/lib/file_context_reader.php';
require_once dirname(__DIR__) . '/lib/error_event_extract.php';

$runContract = require dirname(__DIR__, 3) . '/tests/fixtures/connector_contract_runner.php';
exit($runContract([
    'tmp' => $tmp,
    'excerpt' => static fn(string $f, int $line, int $ctx) => patcherly_shared_read_file_context_excerpt($f, $line, $ctx),
    'location' => 'patcherly_shared_extract_source_location',
    'classify' => static fn(int $status) => QueueManager::classifyIngestStatus($status),
    'queue' => static fn(string $path) => new QueueManager($path),
    'applicator' => static fn() => new PatchApplicator(),
]));
