<?php
/**
 * Log history summary grouping tests.
 * Run: php connectors/php/tests/history_summary_test.php
 */

declare(strict_types=1);

require_once __DIR__ . '/../lib/history_summary.php';

function history_assert(bool $cond, string $msg): void {
    if (!$cond) {
        fwrite(STDERR, "FAIL: $msg\n");
        exit(1);
    }
    echo "ok - $msg\n";
}

$now = strtotime('2026-12-07 10:00:00 UTC');
$at = static function (int $ts): string {
    return '[' . gmdate('Y-m-d H:i:s', $ts) . '] ';
};

$laravel = patcherly_shared_history_parse_event($at($now) . 'production.ERROR: Call to undefined method App\\Cart::total() {"exception":"[object] (Error(code: 0): ... at /var/www/app/Http/Cart.php:12)"}');
history_assert($laravel !== null && $laravel['level'] === 'error', 'Laravel ERROR line parses as error');
history_assert(strpos((string) $laravel['message'], 'Call to undefined method') === 0, 'logger prefix is stripped');

$fatal = patcherly_shared_history_parse_event('[07-Dec-2026 09:00:00 UTC] PHP Fatal error:  Out of memory in /var/www/app/q.php on line 210');
history_assert($fatal !== null && $fatal['level'] === 'fatal' && $fatal['message'] === 'Out of memory', 'PHP fatal parses with its message');
history_assert($fatal['line'] === 210, 'PHP fatal keeps its line');
history_assert(patcherly_shared_history_parse_event($at($now) . 'production.INFO: user logged in') === null, 'INFO lines are skipped');

$groups = patcherly_shared_history_group_events([
    $at($now - 2 * 86400) . 'production.WARNING: slow query',
    $at($now - 3600) . 'production.CRITICAL: queue worker died',
    $at($now - 7200) . 'production.CRITICAL: queue worker died',
    $at($now - 40 * 86400) . 'production.ERROR: too old',
], $now - 30 * 86400);
history_assert(count($groups) === 2, 'old lines are outside the window');
history_assert($groups[0]['level'] === 'fatal' && $groups[0]['count'] === 2, 'fatal group first with its count');
history_assert($groups[0]['first_seen'] < $groups[0]['last_seen'], 'first / last seen span the group');

$dir = sys_get_temp_dir() . '/hist-' . bin2hex(random_bytes(4));
mkdir($dir);
file_put_contents("$dir/app.log", "first line\nERROR second\nERROR third\n");
history_assert(patcherly_shared_history_read_tail("$dir/app.log", 25) === "ERROR third\n", 'tail drops the partial first line');
history_assert(patcherly_shared_history_read_tail("$dir/missing.log", 25) === '', 'missing file reads as empty');

echo "ALL PASSED\n";
