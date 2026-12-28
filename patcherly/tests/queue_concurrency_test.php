<?php
// Direct-access protection.
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals,WordPress.WP.AlternativeFunctions,Generic.PHP.ForbiddenFunctions -- test scaffolding.

/**
 * Queue: a report that arrives at the same moment as another, or during a drain, is never lost.
 *
 *   php connectors/patcherly/tests/queue_concurrency_test.php
 */

define('ABSPATH', sys_get_temp_dir() . '/');

function patcherly_ensure_storage_tree() {}
function patcherly_debug_log($message) {}
function wp_upload_dir() { return ['basedir' => sys_get_temp_dir()]; }
function wp_next_scheduled($hook) { return true; }
function add_action($hook, $callback) {}
function wp_json_encode($data) { return json_encode($data); }

require __DIR__ . '/../includes/storage/queue_manager.php';

if (($argv[1] ?? '') === 'write') { // One visitor: 50 reports in a row.
    $queue = new Patcherly_QueueManager($argv[2]);
    for ($i = 0; $i < 50; $i++) {
        $queue->enqueue(['log_line' => $argv[3] . '-' . $i, 'idempotency_key' => $argv[3] . '-' . $i]);
    }
    exit(0);
}

$failed = 0;
function queue_check($label, $ok) {
    global $failed;
    echo ($ok ? 'PASS' : 'FAIL') . "  {$label}\n";
    $failed += $ok ? 0 : 1;
}

$path = sys_get_temp_dir() . '/patcherly-queue-test-' . getmypid() . '.jsonl';
$queue = new Patcherly_QueueManager($path);

$visitors = [];
for ($v = 0; $v < 6; $v++) {
    $visitors[] = proc_open([PHP_BINARY, __FILE__, 'write', $path, "v{$v}"], [], $pipes);
}
$sent = [];
$send = static function ($payload) use (&$sent) {
    $sent[] = $payload['log_line'];
    return 'success';
};
do {
    $queue->drainQueue($send);
    $running = array_filter($visitors, static fn($p) => proc_get_status($p)['running']);
} while ($running !== []);
$queue->drainQueue($send);
queue_check('300 reports from 6 visitors during drains all arrive', count(array_unique($sent)) === 300);
queue_check('each is sent once', count($sent) === 300);
queue_check('the queue is empty afterwards', $queue->getStats()['queue_size'] === 0);

$queue->enqueue(['log_line' => 'refused']);
$queue->drainQueue(static function ($payload) use ($queue) {
    $queue->enqueue(['log_line' => 'arrived meanwhile']);
    return 'server_error';
});
$rows = array_map(static fn($line) => json_decode($line, true), file($path, FILE_IGNORE_NEW_LINES));
queue_check('a failed report waits for its next try', ($rows[0]['log_line'] ?? '') === 'refused' && ($rows[0]['_retry_count'] ?? 0) === 1);
queue_check('and the one that arrived meanwhile is kept', count($rows) === 2 && $rows[1]['log_line'] === 'arrived meanwhile');

file_put_contents($path, '');
for ($i = 0; $i < 1005; $i++) {
    file_put_contents($path, json_encode(['log_line' => "n{$i}"]) . "\n", FILE_APPEND);
}
$sent = [];
$queue->drainQueue($send);
queue_check('over 1000 waiting reports, the oldest leave first', count($sent) === 1000 && $sent[0] === 'n5');
queue_check('they go to the dead letter queue', $queue->getStats()['dlq_size'] === 5);

array_map('unlink', glob(substr($path, 0, -6) . '*'));
exit($failed ? 1 : 0);
