<?php
/**
 * Robust failure queue: file-locked JSONL append + DLQ + retry with backoff.
 */

if (!defined('ABSPATH')) { exit; }

require_once __DIR__ . '/storage_paths.php';
require_once dirname(__DIR__, 2) . '/includes/api_paths.php';

class Patcherly_QueueManager {
    private $queuePath;
    private $lockPath;
    private $dlqPath;
    private $allowedRoots = [];
    private const MAX_QUEUE_SIZE = 1000;
    /** Longest wait between two tries of the same item. */
    private const MAX_RETRY_WAIT_SECONDS = 300;
    /** A report that could not be delivered for this long goes to the dead letter queue. */
    private const GIVE_UP_AFTER_SECONDS = 3 * 24 * 3600;
    /** Besides every 5xx: the API asks us to come back later (or to renew the token first). */
    private const RETRY_STATUSES = [401, 408, 423, 425, 429];

    /**
     * @param string|null $queuePath Falls back to PATCHERLY_QUEUE_PATH env, then uploads/patcherly/queue.jsonl.
     */
    public function __construct($queuePath = null) {
        patcherly_ensure_storage_tree();
        if ($queuePath === null) {
            $this->queuePath = patcherly_queue_path();
        } else {
            $this->queuePath = $queuePath;
        }
        
        $upload_dir = wp_upload_dir();
        $uploadsRoot = $upload_dir['basedir'] ?? '';
        $this->allowedRoots = array_filter([
            realpath(ABSPATH) ?: ABSPATH,
            $uploadsRoot ? (realpath($uploadsRoot) ?: $uploadsRoot) : null,
        ]);
        $resolvedQueuePath = $this->normalizePathForAllowedRootCheck($this->queuePath);
        if ($resolvedQueuePath === null) {
            throw new RuntimeException(esc_html("Queue path could not be resolved to a safe canonical path: {$this->queuePath}"));
        }
        if (!$this->isPathWithinAllowedRoots($resolvedQueuePath)) {
            throw new RuntimeException(esc_html("Queue path is outside allowed roots: {$resolvedQueuePath}"));
        }
        $this->queuePath = $resolvedQueuePath;
        $this->lockPath = $resolvedQueuePath . '.lock';
        $this->dlqPath = str_replace('.jsonl', '.dlq.jsonl', $resolvedQueuePath);

        $queueDir = dirname($this->queuePath);
        if (!is_dir($queueDir)) {
            wp_mkdir_p($queueDir);
        }
        if (function_exists('patcherly_ensure_directory_protection')) {
            patcherly_ensure_directory_protection($queueDir);
        }

        if (!wp_next_scheduled('patcherly_drain_queue')) {
            wp_schedule_event(time(), 'hourly', 'patcherly_drain_queue');
        }
        add_action('patcherly_drain_queue', [$this, 'drainQueue']);
    }

    /** Canonical absolute path for prefix checks; resolves dirname when the leaf does not exist yet. */
    private function normalizePathForAllowedRootCheck($candidatePath): ?string {
        $candidatePath = (string) $candidatePath;
        $resolved = realpath($candidatePath);
        if ($resolved !== false) {
            return $resolved;
        }
        $base = basename($candidatePath);
        if ($base === '' || $base === '.' || $base === '..') {
            return null;
        }
        $dir = dirname($candidatePath);
        $resolvedDir = realpath($dir);
        if ($resolvedDir === false) {
            return null;
        }
        return $resolvedDir . DIRECTORY_SEPARATOR . $base;
    }

    private function isPathWithinAllowedRoots($candidatePath): bool {
        $resolved = $this->normalizePathForAllowedRootCheck($candidatePath);
        if ($resolved === null) {
            return false;
        }
        foreach ($this->allowedRoots as $root) {
            if ($resolved === $root) return true;
            $prefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
            if (strpos($resolved, $prefix) === 0) return true;
        }
        return false;
    }
    
    /** Enqueue a payload for later retry; returns false on hard write failure. */
    public function enqueue(array $payload): bool {
        if (empty($payload['idempotency_key'])) {
            if (function_exists('wp_generate_uuid4')) {
                $payload['idempotency_key'] = wp_generate_uuid4();
            } else {
                $payload['idempotency_key'] = bin2hex(random_bytes(16));
            }
        }
        try {
            // WP_Filesystem has no flock() equivalent; keep low-level primitives for the advisory lock.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged -- advisory file lock; @ suppresses noise when the lockfile already exists.
            $lockHandle = @fopen($this->lockPath, 'c+');
            if (!$lockHandle || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
                // Lock held - best-effort atomic append fallback.
                // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- disk-full conditions fall through to the DLQ branch below.
                $result = @file_put_contents($this->queuePath, wp_json_encode($payload) . "\n", FILE_APPEND | LOCK_EX);
                if ($result === false) {
                    $lastError = error_get_last();
                    if ($lastError && (strpos($lastError['message'] ?? '', 'disk') !== false ||
                        strpos($lastError['message'] ?? '', 'No space') !== false)) {
                        $this->moveToDLQ(wp_json_encode($payload));
                    }
                }
                if ($lockHandle) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.PHP.NoSilencedErrors.Discouraged -- closing the advisory lock handle.
                    @fclose($lockHandle);
                }
                return $result !== false;
            }

            // Read existing queue
            $queueLines = [];
            if (file_exists($this->queuePath)) {
                try {
                    $content = file_get_contents($this->queuePath);
                    if ($content !== false) {
                        $queueLines = array_filter(array_map('trim', explode("\n", $content)));
                    }
                } catch (\Throwable $e) {
                    patcherly_debug_log('Patcherly QueueManager: Queue file corruption detected, attempting recovery');
                    // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- recovery path; failures are handled below.
                    $content = @file_get_contents($this->queuePath);
                    if ($content !== false) {
                        foreach (explode("\n", $content) as $line) {
                            $line = trim($line);
                            if ($line) {
                                json_decode($line, true);
                                if (json_last_error() === JSON_ERROR_NONE) {
                                    $queueLines[] = $line;
                                }
                            }
                        }
                    }
                }
            }

            // Check queue size limit
            if (count($queueLines) >= self::MAX_QUEUE_SIZE) {
                $evicted = array_slice($queueLines, 0, count($queueLines) - self::MAX_QUEUE_SIZE + 1);
                $queueLines = array_slice($queueLines, count($queueLines) - self::MAX_QUEUE_SIZE + 1);
                $this->moveToDLQ(implode("\n", $evicted) . "\n");
                patcherly_debug_log('Patcherly QueueManager: Queue full, moved ' . count($evicted) . ' entries to dead letter queue');
            }

            // Append + persist
            $queueLines[] = wp_json_encode($payload);
            file_put_contents($this->queuePath, implode("\n", $queueLines) . "\n");

            flock($lockHandle, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closing the advisory lock handle.
            fclose($lockHandle);
            return true;
        } catch (\Throwable $e) {
            if (strpos($e->getMessage(), 'disk') !== false || strpos($e->getMessage(), 'No space') !== false) {
                patcherly_debug_log('Patcherly QueueManager: Disk full, moving to dead letter queue');
                $this->moveToDLQ(wp_json_encode($payload));
            } else {
                patcherly_debug_log("Patcherly QueueManager: Failed writing queue file: {$e->getMessage()}");
            }
            return false;
        }
    }

    /** Queue outcome for an ingest response status. */
    public static function classifyIngestStatus(int $status): string {
        if ($status >= 200 && $status < 300) {
            return 'success';
        }
        if ($status === 409) {
            return 'duplicate';
        }
        if ($status >= 500 || in_array($status, self::RETRY_STATUSES, true)) {
            return 'server_error';
        }
        return 'client_error';
    }

    /** Payload for the next try, or null when it is time to give up. */
    private static function scheduleRetry(array $payload, int $now): ?array {
        $firstFailedAt = (int) ($payload['_first_failed_at'] ?? $now);
        if ($now - $firstFailedAt >= self::GIVE_UP_AFTER_SECONDS) {
            return null;
        }
        $retries = (int) ($payload['_retry_count'] ?? 0);
        $payload['_first_failed_at'] = $firstFailedAt;
        $payload['_retry_count'] = $retries + 1;
        $payload['_next_retry_at'] = $now + min(self::MAX_RETRY_WAIT_SECONDS, 2 ** min($retries, 20));
        return $payload;
    }

    /**
     * Drain queue processing all pending items.
     * 
     * @param callable|null $processItem Optional callback to process items. If null, uses default processing.
     * @return int Number of items processed
     */
    public function drainQueue(?callable $processItem = null): int {
        if (!file_exists($this->queuePath)) {
            return 0;
        }

        $skip_reason = null;
        if (function_exists('patcherly_should_skip_new_error_ingest')
            && patcherly_should_skip_new_error_ingest($skip_reason)
        ) {
            patcherly_debug_log(
                'Patcherly QueueManager: skipping drain (' . (string) $skip_reason . ').'
            );
            return 0;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged -- advisory file lock.
        $lockHandle = @fopen($this->lockPath, 'c+');
        if (!$lockHandle || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
            patcherly_debug_log('Patcherly QueueManager: Queue lock held, skipping drain cycle');
            if ($lockHandle) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.PHP.NoSilencedErrors.Discouraged -- closing advisory lock handle.
                @fclose($lockHandle);
            }
            return 0;
        }

        $processed = 0;

        try {
            $lines = [];
            try {
                $content = file_get_contents($this->queuePath);
                if ($content !== false) {
                    $lines = array_filter(array_map('trim', explode("\n", $content)));
                }
            } catch (\Throwable $e) {
                patcherly_debug_log('Patcherly QueueManager: Queue file corruption detected during drain');
                // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- recovery path; failure is recoverable.
                $content = @file_get_contents($this->queuePath);
                if ($content !== false) {
                    foreach (explode("\n", $content) as $line) {
                        $line = trim($line);
                        if ($line) {
                            json_decode($line, true);
                            if (json_last_error() === JSON_ERROR_NONE) {
                                $lines[] = $line;
                            }
                        }
                    }
                }
            }

            if (empty($lines)) {
                flock($lockHandle, LOCK_UN);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closing advisory lock handle.
                fclose($lockHandle);
                return 0;
            }

            $remaining = [];
            $retryLater = [];
            $now = time();

            foreach ($lines as $line) {
                try {
                    $payload = json_decode($line, true);
                    if (!is_array($payload)) continue;

                    $nextRetry = $payload['_next_retry_at'] ?? 0;
                    if ($nextRetry > $now) {
                        $remaining[] = $line;
                        continue;
                    }

                    try {
                        $result = $processItem ? $processItem($payload) : $this->defaultProcessItem($payload);
                    } catch (\Throwable $e) {
                        patcherly_debug_log("Patcherly QueueManager: Error draining queue item: {$e->getMessage()}, will retry");
                        $result = 'server_error';
                    }

                    if ($result === true || $result === 'success' || $result === 'duplicate') {
                        $processed++;
                        continue;
                    }
                    $retry = $result === 'server_error' ? self::scheduleRetry($payload, $now) : null;
                    if ($retry !== null) {
                        $retryLater[] = wp_json_encode($retry);
                    } else {
                        patcherly_debug_log('Patcherly QueueManager: Queue item cannot be delivered, moving to dead letter queue');
                        $this->moveToDLQ($line);
                    }
                } catch (\Throwable $e) {
                    patcherly_debug_log("Patcherly QueueManager: Skipping corrupted queue line: {$e->getMessage()}");
                    continue;
                }
            }

            $remaining = array_merge($remaining, $retryLater);

            try {
                if (!empty($remaining)) {
                    file_put_contents($this->queuePath, implode("\n", $remaining) . "\n");
                } else {
                    wp_delete_file($this->queuePath);
                }
            } catch (\Throwable $e) {
                patcherly_debug_log("Patcherly QueueManager: Failed to write queue file: {$e->getMessage()}");
            }

            flock($lockHandle, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closing advisory lock handle.
            fclose($lockHandle);
        } catch (\Throwable $e) {
            if ($lockHandle) {
                // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- best-effort lock release in error path.
                @flock($lockHandle, LOCK_UN);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.PHP.NoSilencedErrors.Discouraged -- best-effort lock close in error path.
                @fclose($lockHandle);
            }
            patcherly_debug_log("Patcherly QueueManager: Error during queue drain: {$e->getMessage()}");
        }

        return $processed;
    }
    
    /**
     * Default processing for queue items: send to ingest endpoint.
     * 
     * @param array $payload Payload to process
     * @return string Processing result ('success', 'duplicate', 'server_error', 'client_error')
     */
    private function defaultProcessItem(array $payload): string {
        $server_url = class_exists('Patcherly_Connector_Plugin')
            ? Patcherly_Connector_Plugin::get_configured_server_url()
            : rtrim((string) get_option('patcherly_server_url', ''), '/');

        if ($server_url === '') {
            return 'client_error'; // Missing configuration
        }

        // Require OAuth bundle to sign the request
        if (!function_exists('patcherly_oauth_load_bundle')) {
            require_once dirname(__DIR__, 2) . '/includes/oauth/oauth_client.php';
        }
        $oauth = patcherly_oauth_load_bundle();
        $access_token = is_array($oauth) ? ($oauth['access_token'] ?? '') : '';
        $hmac_secret  = is_array($oauth) ? ($oauth['hmac_secret'] ?? '') : '';

        if (!$access_token) {
            return 'client_error'; // Connector not paired via OAuth
        }

        $tenant_id = (string) get_option('patcherly_cached_tenant_id', '');
        $target_id = (string) get_option('patcherly_cached_target_id', '');
        if ($tenant_id !== '' && empty($payload['tenant_id'])) {
            $payload['tenant_id'] = $tenant_id;
        }
        if ($target_id !== '' && empty($payload['target_id'])) {
            $payload['target_id'] = $target_id;
        }

        $endpoint = $server_url . PatcherlyApiPaths::NAMED_ERRORS_INGEST;
        if (!empty($payload['log_line']) && is_string($payload['log_line'])) {
            if (!function_exists('patcherly_sanitize_log_line_for_ingest')) {
                require_once dirname(__DIR__, 2) . '/includes/security/sanitizer.php';
            }
            $payload['log_line'] = patcherly_sanitize_log_line_for_ingest($payload['log_line']);
        }
        $body = json_encode($payload);
        $path = PatcherlyApiPaths::NAMED_ERRORS_INGEST;
        if (!function_exists('patcherly_next_hmac_timestamp')) {
            require_once dirname(__DIR__, 2) . '/includes/hmac_timestamp.php';
        }
        $timestamp = patcherly_next_hmac_timestamp();

        $headers = [
            'Content-Type'              => 'application/json',
            'Authorization'             => 'Bearer ' . $access_token,
            'X-Patcherly-Timestamp'     => $timestamp,
        ];
        if ($hmac_secret) {
            $canonical = "POST\n{$path}\n{$timestamp}\n{$body}";
            $headers['X-Patcherly-Signature'] = hash_hmac('sha256', $canonical, $hmac_secret);
            if (!empty($oauth['hmac_secret_id'])) {
                $headers['X-Patcherly-Hmac-Kid'] = $oauth['hmac_secret_id'];
            }
        }
        
        $resp = wp_remote_post($endpoint, [
            'timeout' => 12,
            'headers' => $headers,
            'body' => $body
        ]);
        
        if (is_wp_error($resp)) {
            // Network error, retry with backoff
            return 'server_error';
        }
        
        return self::classifyIngestStatus((int) wp_remote_retrieve_response_code($resp));
    }
    
    /**
     * Move data to dead letter queue.
     * 
     * @param string $data Data to move to DLQ
     * @return void
     */
    private function moveToDLQ(string $data): void {
        try {
            // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DLQ is best-effort; failure is logged below.
            @file_put_contents($this->dlqPath, $data . "\n", FILE_APPEND);
        } catch (\Throwable $e) {
            patcherly_debug_log("Patcherly QueueManager: Cannot write to dead letter queue: {$e->getMessage()}");
        }
    }
    
    /**
     * Get queue statistics.
     * 
     * @return array Queue statistics
     */
    public function getStats(): array {
        $stats = [
            'queue_size' => 0,
            'dlq_size' => 0,
            'queue_path' => $this->queuePath,
            'dlq_path' => $this->dlqPath
        ];
        
        if (file_exists($this->queuePath)) {
            $content = @file_get_contents($this->queuePath);
            if ($content !== false) {
                $stats['queue_size'] = count(array_filter(array_map('trim', explode("\n", $content))));
            }
        }
        
        if (file_exists($this->dlqPath)) {
            $content = @file_get_contents($this->dlqPath);
            if ($content !== false) {
                $stats['dlq_size'] = count(array_filter(array_map('trim', explode("\n", $content))));
            }
        }
        
        return $stats;
    }
}

