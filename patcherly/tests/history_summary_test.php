<?php
/**
 * Unit tests for includes/monitoring/history_summary.php (log history summary grouping).
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/var/www/html/');
}

require_once dirname(__DIR__) . '/includes/monitoring/history_summary.php';

function history_fail(string $msg): void {
    fwrite(STDERR, "FAIL: {$msg}\n");
    exit(1);
}

$now = strtotime('2026-12-07 10:00:00 UTC');
$day = 86400;
$fmt = static function (int $ts): string {
    return '[' . gmdate('d-M-Y H:i:s', $ts) . ' UTC] ';
};

$fatal = $fmt($now - 3600) . 'PHP Fatal error:  Allowed memory size of 268435456 bytes exhausted (tried to allocate 20480 bytes) in /var/www/html/wp-content/plugins/related-posts/query.php on line 210';
$fatal_again = $fmt($now - 7200) . 'PHP Fatal error:  Allowed memory size of 268435456 bytes exhausted (tried to allocate 20480 bytes) in /var/www/html/wp-content/plugins/related-posts/query.php on line 210';
$warning = $fmt($now - 2 * $day) . 'PHP Warning:  Undefined array key "sku" in /var/www/html/wp-content/plugins/woo-extras/feed.php on line 88';
$old = $fmt($now - 40 * $day) . 'PHP Notice:  Function x was called incorrectly in /var/www/html/wp-includes/functions.php on line 6121';
$info = $fmt($now - 60) . 'Cron reschedule event ran';

$p = patcherly_history_parse_event($fatal);
if ($p === null || $p['level'] !== 'fatal') {
    history_fail('fatal line should parse as fatal');
}
if ($p['file'] !== 'wp-content/plugins/related-posts/query.php' || $p['line'] !== 210) {
    history_fail('file should be relative to ABSPATH with its line: ' . var_export([$p['file'], $p['line']], true));
}
if (strpos($p['message'], ' in /var/') !== false || strpos($p['message'], 'Allowed memory size') !== 0) {
    history_fail('message should drop the "in /path on line N" suffix: ' . $p['message']);
}
if (patcherly_history_parse_event($info) !== null) {
    history_fail('a line without an error level should be skipped');
}

$groups = patcherly_history_group_events([$warning, $fatal, $fatal_again, $old, $info], $now - 30 * $day);
if (count($groups) !== 2) {
    history_fail('expected 2 groups (old notice and info dropped), got ' . count($groups));
}
if ($groups[0]['level'] !== 'fatal' || $groups[0]['count'] !== 2) {
    history_fail('fatal group should come first with count 2');
}
if ($groups[0]['last_seen'] !== gmdate('c', $now - 3600) || $groups[0]['first_seen'] !== gmdate('c', $now - 7200)) {
    history_fail('first / last seen should span the group');
}
if ($groups[1]['level'] !== 'warning' || $groups[1]['line'] !== 88) {
    history_fail('warning group should follow');
}
if (count(patcherly_history_group_events([$warning, $fatal], 0, 1)) !== 1) {
    history_fail('max_groups should cap the list');
}

echo "OK history_summary\n";
