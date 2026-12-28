<?php
/**
 * Pins PHP multi-tail: serverLogPaths are all candidates; custom-first order
 * from the API is preserved; validateLogPath accepts /var/log/apache2/*.log.
 * Also how new lines are read; same cases as agent_flow in the Node.js and Python connectors.
 *
 * Usage: php connectors/php/tests/multi_tail_log_paths_test.php
 */

putenv('PATCHERLY_AGENT_NOAUTORUN=1');
error_reporting(E_ALL & ~E_DEPRECATED);

require_once dirname(__DIR__) . '/patcherly_agent.php';

function mt_fail(string $msg): void {
    fwrite(STDERR, "FAIL: {$msg}\n");
    exit(1);
}

class MultiTailProbeAgent extends PHPAgent {
    public $seen = [];

    public function processError($errorContext, string $source = 'log_monitor', ?int $occurredAt = null) {
        $this->seen[] = $errorContext;
    }

    /** One look at the log: the number of errors found. */
    public function poll(string $path): int {
        $this->seen = [];
        $m = new ReflectionMethod(PHPAgent::class, 'pollOneLogPath');
        $m->setAccessible(true);
        $m->invoke($this, $path);
        return count($this->seen);
    }

    public function __construct() {
        // Skip parent ctor (OAuth / network).
    }

    public function setServerPaths(array $paths): void {
        $ref = new ReflectionClass(PHPAgent::class);
        $p = $ref->getProperty('serverLogPaths');
        $p->setAccessible(true);
        $p->setValue($this, $paths);
        $lf = $ref->getProperty('logFile');
        $lf->setAccessible(true);
        $lf->setValue($this, $paths[0] ?? 'logs/error.log');
    }

    /** @return list<string> */
    public function exposeMonitored(): array {
        $m = new ReflectionMethod(PHPAgent::class, 'monitoredLogPaths');
        $m->setAccessible(true);
        return $m->invoke($this);
    }
}

$tmp = sys_get_temp_dir() . '/patcherly_mt_' . bin2hex(random_bytes(4));
if (!mkdir($tmp) && !is_dir($tmp)) {
    mt_fail("cannot create tmp {$tmp}");
}
$custom = $tmp . '/studioweb19-error.log';
$preset = $tmp . '/apache-error.log';
file_put_contents($custom, "old\n");
file_put_contents($preset, "old\n");

try {
    PHPAgent::validateLogPath('/var/log/apache2/studioweb19-error.log');
} catch (Throwable $e) {
    mt_fail('validateLogPath must accept apache vhost custom path: ' . $e->getMessage());
}

$agent = new MultiTailProbeAgent();
// Custom first (API merge order), then preset — both must be tailed.
$agent->setServerPaths([$custom, $preset]);
$monitored = $agent->exposeMonitored();
if (count($monitored) < 2) {
    mt_fail('expected multi-tail of custom + preset, got: ' . implode(', ', $monitored));
}
if ($monitored[0] !== $custom) {
    mt_fail('custom path must be first (wins over preset): ' . $monitored[0]);
}
if (!in_array($preset, $monitored, true)) {
    mt_fail('preset path must still be monitored');
}

$fatal = "PHP Fatal error:  Uncaught Error: boom in /app/cart.php:3\nStack trace:\n#0 {main}\n  thrown in /app/cart.php on line 3\n";
$expect = static function (int $count, string $what) use ($agent, $custom): void {
    $found = $agent->poll($custom);
    if ($found !== $count) {
        mt_fail("{$what}: expected {$count}, got {$found}");
    }
};
file_put_contents($custom, $fatal);
$expect(0, 'errors from before the agent started are old');
file_put_contents($custom, $fatal, FILE_APPEND);
$expect(1, 'a new error is read');
touch($custom, time() + 60);
$expect(0, 'touching the log is not a new error');
file_put_contents($custom, substr($fatal, 0, -9), FILE_APPEND);
$agent->poll($custom);
file_put_contents($custom, substr($fatal, -9), FILE_APPEND);
$agent->poll($custom);
if (count($agent->seen) > 1 || strpos(implode('', $agent->seen), '/app/cart.php') === false && $agent->seen !== []) {
    mt_fail('a line that is still being written is read once, whole: ' . json_encode($agent->seen));
}
file_put_contents($custom, "another file\n" . str_repeat("x\n", 500) . $fatal);
$expect(1, 'a new file in place of the log is read from its start');
file_put_contents($custom, $fatal);
$expect(1, 'a truncated log is read from its start');
unlink($custom);
$expect(0, 'no log');
file_put_contents($custom, $fatal);
$expect(1, 'a log that appears is new from its first line');

// Errors saved while the API was down are sent later, also when the log is not UTF-8.
require_once dirname(__DIR__) . '/queue_manager.php';
putenv('PATCHERLY_TARGET_ROOTS=' . realpath($tmp));
$queue = new QueueManager(realpath($tmp) . '/queue.jsonl');
$queue->enqueue(['log_line' => "Pr\xE9nom is missing"]);
$sent = [];
$queue->drainQueue(static function (array $payload) use (&$sent): bool {
    $sent[] = $payload['log_line'];
    return true;
});
if (count($sent) !== 1 || strpos($sent[0], 'nom is missing') === false) {
    mt_fail('a queued error in another encoding is sent: ' . json_encode($sent));
}
$agentSource = (string) file_get_contents(dirname(__DIR__) . '/patcherly_agent.php');
if (preg_match('/while \(true\) \{.*\$this->drainQueue\(\);.*sleep\(5\);/s', $agentSource) !== 1) {
    mt_fail('the agent loop must send the queued errors');
}

// Cleanup
@unlink($tmp . '/queue.jsonl.lock');
@unlink($custom);
@unlink($preset);
@rmdir($tmp);

echo "multi_tail_log_paths_test.php: OK\n";
