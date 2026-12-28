<?php
declare(strict_types=1);
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals,WordPress.WP.AlternativeFunctions -- dev-only contract test.

/**
 * Shared connector contract (tests/fixtures/connector_contract.json), same cases as the
 * Node, PHP and Python connectors.
 *
 * Run: php connectors/patcherly/tests/connector_contract_test.php
 */

$tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'patcherly-wp-contract-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700, true);
$tmp = realpath($tmp);
define('ABSPATH', $tmp . DIRECTORY_SEPARATOR);

function wp_upload_dir() { return ['basedir' => ABSPATH, 'baseurl' => 'http://example.test']; }
function wp_mkdir_p($dir) { return is_dir($dir) || mkdir($dir, 0700, true); }
function wp_json_encode($data) { return json_encode($data); }
function wp_delete_file($file) { @unlink($file); }
function wp_next_scheduled($hook) { return true; }
function add_action(...$args) {}
function apply_filters($hook, $value) { return $value; }
function esc_html($text) { return $text; }
function patcherly_debug_log($message) {}

$plugin = dirname(__DIR__) . '/includes/';
require_once $plugin . 'storage/queue_manager.php';
require_once $plugin . 'apply/patch_applicator.php';
require_once $plugin . 'security/sanitizer.php';
require_once $plugin . 'context/file_context_reader.php';
require_once $plugin . 'monitoring/path_extract.php';
require_once $plugin . 'monitoring/error_event_extract.php';

$runContract = require dirname(__DIR__, 3) . '/tests/fixtures/connector_contract_runner.php';
exit($runContract([
    'tmp' => $tmp,
    'excerpt' => static fn(string $f, int $line, int $ctx) => patcherly_read_file_context_excerpt($f, $line, $ctx),
    'location' => 'patcherly_extract_source_location',
    'classify' => static fn(int $status) => Patcherly_QueueManager::classifyIngestStatus($status),
    'queue' => static fn(string $path) => new Patcherly_QueueManager($path),
    'applicator' => static fn() => new Patcherly_PatchApplicator(),
]));
