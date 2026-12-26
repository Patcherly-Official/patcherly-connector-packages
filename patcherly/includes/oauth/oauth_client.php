<?php
/**
 * OAuth 2.0 Device Authorization Grant client.
 *
 * Loaded at plugin boot via patcherly_bootstrap_require() in patcherly.php (before the main class).
 * Stores one option per field (autoload=false). Secret fields (access_token, refresh_token,
 * hmac_secret) are encrypted at rest with libsodium secretbox using a key derived from
 * wp_salt('secure_auth') + a per-install nonce. Envelope: `pcx1:` || base64(nonce(24) || ct).
 * Plaintext is accepted on read (graceful fallback / legacy compat) and re-encrypted on next save.
 *
 * Public API:
 *   patcherly_oauth_request_device_code(api_base, client_id, scopes, target_host)
 *   patcherly_oauth_poll_for_token(api_base, client_id, device_code, interval, max_wait)
 *   patcherly_oauth_refresh_token(api_base, client_id, refresh_token)
 *   patcherly_oauth_revoke_token(api_base, client_id, token)
 *   patcherly_oauth_signal_disconnect_best_effort(api_base, client_id, refresh_token, access_token)
 *   patcherly_oauth_save_bundle(bundle) / load_bundle() / clear()
 *   patcherly_oauth_is_expired(skew = 30) / is_paired()
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once dirname(__DIR__) . '/api_paths.php';
require_once dirname(__DIR__) . '/hmac_timestamp.php';

if (!defined('PATCHERLY_OAUTH_OPTION_PREFIX')) {
    define('PATCHERLY_OAUTH_OPTION_PREFIX', 'patcherly_oauth_');
}

if (!class_exists('Patcherly_OAuth_Server_Error')) {
    /**
     * Server-reported OAuth error carrying the structured `detail` body.
     * Thrown on non-2xx OAuth responses so the AJAX layer can branch on getStatus()/getDetail()
     * (e.g. surface a target_not_registered CTA) instead of rolling over to the fallback host.
     */
    class Patcherly_OAuth_Server_Error extends \RuntimeException
    {
        /** @var int */
        private $status;
        /** @var array<string,mixed>|string */
        private $detail;

        /**
         * @param int $status
         * @param array<string,mixed>|string $detail
         */
        public function __construct(int $status, $detail, string $message = '')
        {
            parent::__construct($message !== '' ? $message : ("HTTP $status"));
            $this->status = $status;
            $this->detail = $detail;
        }

        public function getStatus(): int
        {
            return $this->status;
        }

        /**
         * @return array<string,mixed>|string
         */
        public function getDetail()
        {
            return $this->detail;
        }
    }
}

if (!function_exists('patcherly_oauth_user_agent')) {
    /** Build the connector User-Agent. Reads the version at runtime from the plugin header. */
    function patcherly_oauth_user_agent(): string
    {
        $version = '';
        if (function_exists('patcherly_plugin_header_data')) {
            $header = patcherly_plugin_header_data();
            if (is_array($header) && !empty($header['version'])) {
                $version = (string) $header['version'];
            }
        }
        return $version !== ''
            ? 'patcherly-connector-wordpress/' . $version
            : 'patcherly-connector-wordpress';
    }
}

if (!function_exists('patcherly_oauth_post_form')) {
    /**
     * @param array<string,string> $fields
     * @return array{0:int,1:array<string,mixed>}
     */
    function patcherly_oauth_post_form(string $apiBase, string $pathSuffix, array $fields): array
    {
        $url = rtrim($apiBase, '/') . $pathSuffix;
        $resp = wp_remote_post($url, [
            'timeout' => 30,
            'redirection' => 0,
            'headers' => [
                'Accept' => 'application/json',
                'User-Agent' => patcherly_oauth_user_agent(),
            ],
            'body' => $fields,
        ]);
        if (is_wp_error($resp)) {
            throw new RuntimeException(esc_html('HTTP error: ' . $resp->get_error_message()));
        }
        $status = (int) wp_remote_retrieve_response_code($resp);
        $body = (string) wp_remote_retrieve_body($resp);
        $parsed = json_decode($body, true);
        if (!is_array($parsed)) {
            $parsed = ['raw' => $body];
        }
        return [$status, $parsed];
    }
}

if (!function_exists('patcherly_oauth_request_device_code')) {
    /**
     * Request a device + user code. Passing $targetHost lets the API fail fast with
     * `target_not_registered`. Non-200 responses throw Patcherly_OAuth_Server_Error with the detail body.
     *
     * @param array<int,string> $scopes
     * @return array<string,mixed>
     */
    function patcherly_oauth_request_device_code(string $apiBase, string $clientId, array $scopes = [], string $targetHost = ''): array
    {
        if ($scopes === []) {
            $scopes = ['ingest', 'patch', 'audit', 'files'];
        }
        $form = [
            'client_id' => $clientId,
            'scope'     => implode(' ', $scopes),
        ];
        if ($targetHost !== '') {
            $form['target_host'] = $targetHost;
        }
        [$status, $body] = patcherly_oauth_post_form($apiBase, PatcherlyApiPaths::NAMED_OAUTH_DEVICE, $form);
        if ($status !== 200) {
            $detail = $body['detail'] ?? $body;
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- $status is int-typed, $detail is stored as an object property and only ever escaped at display sites.
            throw new Patcherly_OAuth_Server_Error((int) $status, $detail);
        }
        return $body;
    }
}

if (!function_exists('patcherly_oauth_poll_for_token')) {
    /**
     * Poll `/v1/oauth/token` until the device code is approved.
     *
     * Two operating modes, switched by `$maxWaitSeconds`:
     *
     *  - **Long-poll (CLI)** - `$maxWaitSeconds > 0`. The function sleeps
     *    `$interval` seconds between polls (with RFC 8628 `slow_down`
     *    back-off), returns the bundle on approval, and throws
     *    "Device authorization timed out" if it runs past the deadline.
     *
     *  - **Single-shot (browser-driven via admin-ajax)** - *    `$maxWaitSeconds <= 0`. The function does exactly ONE exchange
     *    with the token endpoint and either:
     *      - returns the bundle on 200,
     *      - throws `RuntimeException("authorization_pending")` or
     *        `RuntimeException("slow_down")` so the AJAX caller can map
     *        those to HTTP 202 (browser keeps polling silently),
     *      - throws `RuntimeException("Token exchange failed (HTTP X)")`
     *        on any definitive error (access_denied / expired_token /
     *        invalid_grant / 5xx).
     *
     *    Pre-fix the loop used `while ((time() - $start) < 0)` which
     *    short-circuits BEFORE the first iteration, so the function
     *    unconditionally fell through to "Device authorization timed out"
     *    and the AJAX handler returned 502 on every poll - pairing via
     *    the WP settings page never advanced past step 3 because the
     *    browser was talking to a function that never even contacted the
     *    Patcherly API. The do/while + `$singleShot` branch fixes that.
     */
    function patcherly_oauth_poll_for_token(
        string $apiBase,
        string $clientId,
        string $deviceCode,
        int $interval = 5,
        int $maxWaitSeconds = 900
    ): array {
        $interval   = max(1, $interval);
        $singleShot = ($maxWaitSeconds <= 0);
        $start      = time();
        do {
            [$status, $body] = patcherly_oauth_post_form($apiBase, PatcherlyApiPaths::NAMED_OAUTH_TOKEN, [
                'grant_type'  => 'urn:ietf:params:oauth:grant-type:device_code',
                'device_code' => $deviceCode,
                'client_id'   => $clientId,
            ]);
            if ($status === 200) {
                if (isset($body['expires_in']) && is_numeric($body['expires_in'])) {
                    $body['expires_at'] = gmdate('Y-m-d\TH:i:s\Z', time() + (int) $body['expires_in']);
                }
                return $body;
            }
            $detail = $body['detail'] ?? '';
            if ($detail === 'authorization_pending' || $detail === 'slow_down') {
                if ($singleShot) {
                    // Bubble the OAuth code up so the AJAX caller can map
                    // it to HTTP 202 (the JS poll loop treats 202 as
                    // "keep polling silently" -- RFC 8628 §3.5).
                    throw new RuntimeException(esc_html((string) $detail));
                }
                if ($detail === 'slow_down') {
                    $interval += 5;
                }
                sleep($interval);
                continue;
            }
            // Definitive error from the token endpoint: access_denied,
            // expired_token, invalid_grant, 5xx upstream. Same in both
            // modes -- the JS / CLI maps this to a user-facing error.
            throw new RuntimeException(esc_html("Token exchange failed (HTTP $status)"));
        } while (!$singleShot && (time() - $start) < $maxWaitSeconds);
        // Reached only by the long-poll path when it runs past its
        // deadline without ever receiving approval. Single-shot mode
        // always returns or throws inside the do-body.
        throw new RuntimeException(esc_html__('Device authorization timed out', 'patcherly'));
    }
}

if (!defined('PATCHERLY_OAUTH_LOCAL_REFRESH_RETRIES')) {
    // Used until the API has sent a number. Keep in sync with settings_schema connector_local_refresh_retries.
    define('PATCHERLY_OAUTH_LOCAL_REFRESH_RETRIES', 3);
}

if (!function_exists('patcherly_oauth_local_refresh_retries')) {
    /** Tries to renew the token: the number that came with the saved token (at most 5), else the default. */
    function patcherly_oauth_local_refresh_retries(): int
    {
        $n = (int) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'local_refresh_retries', 0);
        return $n > 0 ? min($n, 5) : (int) PATCHERLY_OAUTH_LOCAL_REFRESH_RETRIES;
    }
}

if (!function_exists('patcherly_oauth_classify_refresh_failure')) {
    /** @param array<string,mixed>|null $body */
    function patcherly_oauth_classify_refresh_failure(?int $status = null, ?array $body = null, ?string $message = null): string
    {
        if ($status !== null) {
            $detail = '';
            if (is_array($body)) {
                $detail = strtolower((string) ($body['detail'] ?? $body['error'] ?? $body['error_description'] ?? ''));
            }
            if ($status === 400 || $status === 401 || strpos($detail, 'invalid_grant') !== false || strpos($detail, 'invalid_token') !== false || strpos($detail, 'revoked') !== false) {
                return 'auth_death';
            }
            if ($status >= 500 || $status === 0 || $status === 408 || $status === 429) {
                return 'transient';
            }
            if ($status >= 400 && $status < 500) {
                return 'auth_death';
            }
            return 'transient';
        }
        $msg = strtolower((string) $message);
        foreach (['timeout', 'timed out', 'curl', 'connection', 'network', 'refused', 'reset'] as $needle) {
            if (strpos($msg, $needle) !== false) {
                return 'transient';
            }
        }
        if (strpos($msg, 'invalid_grant') !== false || strpos($msg, 'invalid_token') !== false) {
            return 'auth_death';
        }
        if (preg_match('/http\s+(\d{3})/i', $msg, $m)) {
            return patcherly_oauth_classify_refresh_failure((int) $m[1], null, null);
        }
        return 'transient';
    }
}

if (!function_exists('patcherly_oauth_refresh_token')) {
    /**
     * Exchange a refresh token at the Patcherly token endpoint.
     *
     * When ``refresh_failed_at`` is set (dead chain), skip the network call
     * unless at least ~24h have passed since the last attempt while failed.
     * That daily one-shot still lets soft-skip / needs_reauth stamp run for
     * stuck sites (Rescue MU and ``maybe_refresh`` both call this helper).
     */
    function patcherly_oauth_refresh_token(string $apiBase, string $clientId, string $refreshToken): array
    {
        if (patcherly_oauth_calls_stopped() !== '') {
            $ex = new RuntimeException(esc_html('Refresh skipped (calls stopped by the API)'));
            $ex->refreshClass = 'auth_death_throttled';
            throw $ex;
        }
        if (function_exists('patcherly_oauth_is_refresh_failed') && patcherly_oauth_is_refresh_failed()) {
            $window = defined('PATCHERLY_OAUTH_REFRESH_FAILED_RETRY_SECONDS')
                ? (int) PATCHERLY_OAUTH_REFRESH_FAILED_RETRY_SECONDS
                : 86400;
            if ($window < 1) {
                $window = 86400;
            }
            $lastAttempt = (int) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_attempt_at', 0);
            $now = time();
            if ($lastAttempt > 0 && ($now - $lastAttempt) < $window) {
                // Distinct from auth_death so Rescue / maybe_refresh do not
                // re-signal revoke or re-stamp refresh_failed_at on every poll.
                $ex = new RuntimeException(esc_html('Refresh failed (refresh chain marked dead)'));
                $ex->refreshClass = 'auth_death_throttled';
                throw $ex;
            }
            update_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_attempt_at', $now, false);
        }
        try {
            [$status, $body] = patcherly_oauth_post_form($apiBase, PatcherlyApiPaths::NAMED_OAUTH_TOKEN, [
                'grant_type'    => 'refresh_token',
                'refresh_token' => $refreshToken,
                'client_id'     => $clientId,
            ]);
        } catch (\Throwable $e) {
            $ex = new RuntimeException(esc_html('Refresh failed (network)'));
            $ex->refreshClass = 'transient';
            throw $ex;
        }
        if ($status !== 200) {
            $ex = new RuntimeException(esc_html("Refresh failed (HTTP $status)"));
            $ex->refreshClass = patcherly_oauth_classify_refresh_failure($status, is_array($body) ? $body : null, null);
            if (isset($body['resume'])) {
                patcherly_oauth_stop_calls($refreshToken, (string) $body['resume']);
            }
            if (($body['error_description'] ?? '') === 'site_disabled') {
                $ex->refreshClass = 'auth_death_throttled'; // The API already knows: nothing to report.
            }
            throw $ex;
        }
        if (isset($body['expires_in']) && is_numeric($body['expires_in'])) {
            $body['expires_at'] = gmdate('Y-m-d\TH:i:s\Z', time() + (int) $body['expires_in']);
        }
        return $body;
    }
}

if (!function_exists('patcherly_oauth_revoke_token')) {
    function patcherly_oauth_revoke_token(
        string $apiBase,
        string $clientId,
        string $token,
        ?string $trigger = null,
        ?string $lifecycle = null
    ): void {
        $fields = [
            'token'     => $token,
            'client_id' => $clientId,
        ];
        if (is_string($trigger) && $trigger !== '') {
            $fields['trigger'] = $trigger;
        }
        // Deactivate/uninstall goodbye — server stamps agent_lifecycle.
        if (is_string($lifecycle) && $lifecycle !== '') {
            $fields['lifecycle'] = $lifecycle;
        }
        patcherly_oauth_post_form($apiBase, PatcherlyApiPaths::NAMED_OAUTH_REVOKE, $fields);
    }
}

if (!function_exists('patcherly_oauth_signal_disconnect_best_effort')) {
    /**
     * Best-effort revoke. Default trigger=auth_failure; intentional disconnect uses logout.
     * Optional $lifecycle (deactivated|uninstalled) is for connector-gone goodbyes only.
     */
    function patcherly_oauth_signal_disconnect_best_effort(
        string $apiBase,
        string $clientId,
        ?string $refreshToken = null,
        ?string $accessToken = null,
        string $trigger = 'auth_failure',
        ?string $lifecycle = null
    ): void {
        $token = (is_string($refreshToken) && $refreshToken !== '')
            ? $refreshToken
            : ((is_string($accessToken) && $accessToken !== '') ? $accessToken : null);
        if ($token === null) {
            return;
        }
        try {
            patcherly_oauth_revoke_token($apiBase, $clientId, $token, $trigger, $lifecycle);
        } catch (\Throwable $e) {
            // best effort
        }
    }
}

if (!function_exists('patcherly_oauth_signal_soft_hold_best_effort')) {
    function patcherly_oauth_signal_soft_hold_best_effort(
        string $apiBase,
        ?string $accessToken,
        ?string $hmacSecret,
        ?string $hmacKid = null
    ): void {
        if ($apiBase === '' || !is_string($accessToken) || $accessToken === '' || !is_string($hmacSecret) || $hmacSecret === '') {
            return;
        }
        try {
            $path = PatcherlyApiPaths::NAMED_TARGETS_CONNECTOR_RECONNECT_SIGNAL;
            $body = wp_json_encode(['phase' => 'soft_hold', 'last_error_class' => 'transient']);
            if (!is_string($body) || $body === '') {
                return;
            }
            $ts = patcherly_next_hmac_timestamp();
            $canonical = "POST\n{$path}\n{$ts}\n" . $body;
            $sig = hash_hmac('sha256', $canonical, $hmacSecret);
            $headers = [
                'Content-Type' => 'application/json',
                'Accept' => 'application/json',
                'Authorization' => 'Bearer ' . $accessToken,
                'X-Patcherly-Timestamp' => $ts,
                'X-Patcherly-Signature' => $sig,
            ];
            if (is_string($hmacKid) && $hmacKid !== '') {
                $headers['X-Patcherly-Hmac-Kid'] = $hmacKid;
            }
            wp_remote_post(rtrim($apiBase, '/') . $path, [
                'timeout' => 15,
                'headers' => $headers,
                'body' => $body,
            ]);
        } catch (\Throwable $e) {
            // best effort
        }
    }
}

if (!defined('PATCHERLY_OAUTH_SECRET_PREFIX')) {
    // Versioned envelope tag - bump when the AEAD primitive or key derivation changes.
    define('PATCHERLY_OAUTH_SECRET_PREFIX', 'pcx1:');
}

if (!function_exists('patcherly_oauth_libsodium_available')) {
    /** True when libsodium is wired up enough for `secretbox` encryption. */
    function patcherly_oauth_libsodium_available(): bool
    {
        return function_exists('sodium_crypto_secretbox')
            && function_exists('sodium_crypto_secretbox_open')
            && function_exists('random_bytes')
            && defined('SODIUM_CRYPTO_SECRETBOX_NONCEBYTES')
            && defined('SODIUM_CRYPTO_SECRETBOX_KEYBYTES');
    }
}

if (!function_exists('patcherly_oauth_secret_key')) {
    /**
     * Derive the 32-byte AEAD key from wp_salt('secure_auth') + a lazy per-install nonce.
     * Returns '' when wp_salt or libsodium is unavailable - callers MUST check.
     */
    function patcherly_oauth_secret_key(): string
    {
        if (!function_exists('wp_salt') || !patcherly_oauth_libsodium_available()) {
            return '';
        }
        $nonce = (string) get_option('patcherly_oauth_install_nonce', '');
        if ($nonce === '') {
            try {
                $nonce = bin2hex(random_bytes(16));
            } catch (\Throwable $e) {
                return '';
            }
            update_option('patcherly_oauth_install_nonce', $nonce, false);
        }
        return hash('sha256', wp_salt('secure_auth') . $nonce, true);
    }
}

if (!function_exists('patcherly_oauth_encrypt')) {
    /** Encrypt at rest; returns `pcx1:<base64(nonce|ct)>`, or the plaintext if libsodium is unavailable. */
    function patcherly_oauth_encrypt(string $plain): string
    {
        if ($plain === '') {
            return '';
        }
        if (!patcherly_oauth_libsodium_available()) {
            return $plain;
        }
        $key = patcherly_oauth_secret_key();
        if ($key === '' || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            return $plain;
        }
        try {
            $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $ct = sodium_crypto_secretbox($plain, $n, $key);
            return PATCHERLY_OAUTH_SECRET_PREFIX . base64_encode($n . $ct);
        } catch (\Throwable $e) {
            return $plain;
        }
    }
}

if (!function_exists('patcherly_oauth_decrypt')) {
    /**
     * Decrypt a `pcx1:`-tagged value. Returns the input untouched on missing prefix
     * (plaintext compat), unavailable libsodium, or decrypt failure - never null, so a
     * corrupted bundle fails fast at the server instead of sending an empty Authorization.
     */
    function patcherly_oauth_decrypt(string $value): string
    {
        if ($value === '' || strncmp($value, PATCHERLY_OAUTH_SECRET_PREFIX, strlen(PATCHERLY_OAUTH_SECRET_PREFIX)) !== 0) {
            return $value;
        }
        if (!patcherly_oauth_libsodium_available()) {
            return $value;
        }
        $key = patcherly_oauth_secret_key();
        if ($key === '' || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            return $value;
        }
        $raw = base64_decode(substr($value, strlen(PATCHERLY_OAUTH_SECRET_PREFIX)), true);
        if ($raw === false || strlen($raw) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + 1) {
            return $value;
        }
        $n = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ct = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        try {
            $pt = sodium_crypto_secretbox_open($ct, $n, $key);
        } catch (\Throwable $e) {
            return $value;
        }
        return is_string($pt) ? $pt : $value;
    }
}

if (!function_exists('patcherly_oauth_save_bundle')) {
    /**
     * Persist an OAuth bundle to wp_options.
     *
     * @param array $bundle           Decoded bundle (access_token, refresh_token,
     *                                 expires_at, hmac_secret, hmac_secret_id,
     *                                 target_id, tenant_id, scope).
     * @param bool  $clearRefreshFailed When true (default), also clear the
     *                                 ``refresh_failed_at`` flag - appropriate
     *                                 for callers whose save means "a round-trip
     *                                 with the token endpoint just succeeded"
     *                                 (initial device-auth pairing, refresh
     *                                 rotation). Pass false when the save is
     *                                 NOT proof of a healthy chain - currently
     *                                 the only such caller is the lazy
     *                                 re-encrypt branch of ``load_bundle()``,
     *                                 which writes the bundle back without
     *                                 ever talking to the server.
     */
    function patcherly_oauth_save_bundle(array $bundle, bool $clearRefreshFailed = true): void
    {
        // Only these three fields are encrypted at rest; everything else stays plaintext for debuggability.
        $secret_fields = ['access_token', 'refresh_token', 'hmac_secret'];

        $write = static function (string $key, $value) use ($secret_fields): void {
            if ($value === null || $value === '') {
                delete_option(PATCHERLY_OAUTH_OPTION_PREFIX . $key);
                return;
            }
            if (in_array($key, $secret_fields, true)) {
                $value = patcherly_oauth_encrypt((string) $value);
            }
            update_option(PATCHERLY_OAUTH_OPTION_PREFIX . $key, $value, false);
        };
        $write('access_token',   $bundle['access_token'] ?? null);
        $write('refresh_token',  $bundle['refresh_token'] ?? null);
        $write('expires_at',     $bundle['expires_at'] ?? null);
        $write('hmac_secret',    $bundle['hmac_secret'] ?? null);
        $write('hmac_secret_id', $bundle['hmac_secret_id'] ?? null);
        $write('target_id',      isset($bundle['target_id']) ? (int) $bundle['target_id'] : null);
        $write('tenant_id',      isset($bundle['tenant_id']) ? (int) $bundle['tenant_id'] : null);
        $write('scope',          $bundle['scope'] ?? null);
        // Only in answers of the token endpoint; load_bundle() leaves it out.
        if (isset($bundle['local_refresh_retries'])) {
            $write('local_refresh_retries', (int) $bundle['local_refresh_retries']);
        }
        // Saving a bundle is proof a round-trip with the token endpoint
        // succeeded (either the initial device-auth pairing or a refresh
        // rotation). Either way, the refresh chain is alive - clear any
        // stale "refresh failed" flag so the page-header headline goes
        // back to the green "Site connected" copy. Opt-out via the
        // ``$clearRefreshFailed`` parameter for the no-network re-encrypt
        // path inside ``load_bundle()``, which only persists the existing
        // bundle in encrypted form and proves nothing about chain health.
        if ($clearRefreshFailed && function_exists('patcherly_oauth_clear_refresh_failed')) {
            patcherly_oauth_clear_refresh_failed();
        }
    }
}

if (!function_exists('patcherly_oauth_load_bundle')) {
    function patcherly_oauth_load_bundle(): ?array
    {
        $access_raw = (string) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'access_token', '');
        if ($access_raw === '') {
            return null;
        }
        $needs_reencrypt = false;
        $access = patcherly_oauth_decrypt($access_raw);
        if ($access === $access_raw && strncmp($access_raw, PATCHERLY_OAUTH_SECRET_PREFIX, strlen(PATCHERLY_OAUTH_SECRET_PREFIX)) !== 0) {
            // Plaintext detected - schedule a transparent re-encrypt on this load.
            $needs_reencrypt = patcherly_oauth_libsodium_available();
        }

        $refresh_raw = (string) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_token', '');
        $hmac_raw    = (string) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'hmac_secret', '');
        $bundle = [
            'access_token'   => $access,
            'refresh_token'  => patcherly_oauth_decrypt($refresh_raw),
            'expires_at'     => get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'expires_at', ''),
            'hmac_secret'    => patcherly_oauth_decrypt($hmac_raw),
            'hmac_secret_id' => get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'hmac_secret_id', ''),
            'target_id'      => (int) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'target_id', 0) ?: null,
            'tenant_id'      => (int) get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'tenant_id', 0) ?: null,
            'scope'          => get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'scope', ''),
        ];

        if ($needs_reencrypt) {
            // Re-encrypt the on-disk bundle without touching the
            // refresh-failed flag - we're persisting the SAME bundle in a
            // more secure form, not proving anything about chain health.
            patcherly_oauth_save_bundle($bundle, false);
        }

        return $bundle;
    }
}

if (!function_exists('patcherly_oauth_clear')) {
    function patcherly_oauth_clear(): void
    {
        foreach (['access_token', 'refresh_token', 'expires_at', 'hmac_secret', 'hmac_secret_id', 'target_id', 'tenant_id', 'scope', 'local_refresh_retries'] as $k) {
            delete_option(PATCHERLY_OAUTH_OPTION_PREFIX . $k);
        }
        // Disconnect also wipes the "refresh chain dead" flag - there's no
        // bundle left to be dead about, and the next pairing should start
        // from a clean slate so its first failed attempt (if any) sets a
        // fresh timestamp instead of an ancient one left over from the
        // previous pairing.
        if (function_exists('patcherly_oauth_clear_refresh_failed')) {
            patcherly_oauth_clear_refresh_failed();
        }
        // Paired site host is part of the OAuth pairing surface - clear it with
        // the bundle. Tenant/target/post-pair options stay for the disconnect
        // path to delete (same as ajax_oauth_disconnect).
        if (function_exists('patcherly_clear_paired_site_host')) {
            patcherly_clear_paired_site_host();
        } elseif (defined('PATCHERLY_OPTION_PAIRED_SITE_HOST')) {
            delete_option(PATCHERLY_OPTION_PAIRED_SITE_HOST);
        } else {
            delete_option('patcherly_paired_site_host');
        }
        // Keep install_nonce on disconnect - it is not a secret and rotating it would orphan any encrypted state.
    }
}

if (!function_exists('patcherly_oauth_is_expired')) {
    function patcherly_oauth_is_expired(int $skewSeconds = 30): bool
    {
        $expiresAt = get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'expires_at', '');
        if (!is_string($expiresAt) || $expiresAt === '') {
            return true;
        }
        $ts = strtotime($expiresAt);
        if ($ts === false) {
            return true;
        }
        return (time() + $skewSeconds) >= $ts;
    }
}

if (!function_exists('patcherly_oauth_is_paired')) {
    /**
     * Single source of truth for "is this site paired?". Used everywhere as the gate before any
     * outbound HTTP to api.patcherly.com (WP.org plugin-directory guidelines 7 & 9).
     *
     * Intentionally returns true on a dead refresh chain (i.e. when
     * `patcherly_oauth_is_refresh_failed()` is also true) so the daily
     * WP-Cron heartbeat can keep retrying on transient network errors
     * without us silently wiping the bundle on the first failure. Surfaces
     * that distinguish "paired and healthy" from "paired but refresh
     * chain dead" (e.g. ``field_oauth_connection()``) should check
     * ``patcherly_oauth_is_refresh_failed()`` in addition to this.
     */
    function patcherly_oauth_is_paired(): bool
    {
        $access = get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'access_token', '');
        return is_string($access) && $access !== '';
    }
}

if (!function_exists('patcherly_oauth_mark_refresh_failed')) {
    /**
     * Mark the OAuth refresh chain as having failed.
     *
     * Called from ``patcherly.php::maybe_refresh_oauth_bundle()`` whenever
     * the server rejects the refresh (HTTP 4xx ``invalid_grant`` /
     * ``expired_token``, 5xx upstream, transport failure, or a 200 with an
     * empty body). The flag is read by
     * ``field_oauth_connection()`` so the page-header headline reflects
     * reality ("Connection lost - please reconnect") instead of the green
     * "Site connected" copy, which previously kept claiming all-clear
     * forever because nothing wiped the on-disk ``access_token`` when the
     * refresh chain died.
     *
     * Stored as a UNIX timestamp so a future "first observed at" surface
     * (operator-facing diagnostic) can render "Connection lost N hours ago"
     * without another schema migration. ``int`` here, not ``string``, so
     * ``get_option`` round-trips cleanly through MySQL ``LONGTEXT``.
     */
    function patcherly_oauth_mark_refresh_failed(): void
    {
        update_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_at', time(), false);
    }
}

if (!function_exists('patcherly_oauth_clear_refresh_failed')) {
    /**
     * Clear the "refresh chain dead" flag.
     *
     * Called from ``patcherly_oauth_save_bundle()`` (success path of
     * ``maybe_refresh_oauth_bundle()`` and of the initial device-auth flow)
     * and from ``patcherly_oauth_clear()`` (disconnect). Any successful
     * round-trip with the token endpoint is proof the chain is alive
     * again, so the green headline is allowed back.
     */
    function patcherly_oauth_clear_refresh_failed(): void
    {
        delete_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_at');
        delete_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_attempt_at');
        delete_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'stopped');
    }
}

if (!function_exists('patcherly_oauth_stop_calls')) {
    /**
     * The API answered that this site was disconnected, disabled or deleted.
     *
     * $resume 'pairing': no more calls until the site is paired again. Otherwise the
     * site is only disabled: check again in a day, or when Patcherly pings the site.
     *
     * @param string $token Access or refresh token that got the answer. An answer about an
     *                      older token does not stop a new pairing.
     */
    function patcherly_oauth_stop_calls(string $token, string $resume): void
    {
        $bundle = patcherly_oauth_load_bundle();
        if ($bundle === null || !in_array($token, [$bundle['access_token'], $bundle['refresh_token']], true)) {
            return;
        }
        update_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'stopped', [
            'resume' => $resume === 'pairing' ? 'pairing' : 'enable',
            'until'  => time() + 86400,
            'token'  => hash('sha256', (string) $bundle['refresh_token']),
        ], false);
        if ($resume === 'pairing') {
            patcherly_oauth_mark_refresh_failed(); // Shows "Reconnect needed" in wp-admin.
        }
    }
}

if (!function_exists('patcherly_oauth_calls_stopped')) {
    /** @return string What ends the stop: 'pairing' or 'enable'. '' when calls are allowed. */
    function patcherly_oauth_calls_stopped(): string
    {
        $stop = get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'stopped', '');
        if (!is_array($stop) || ($stop['resume'] !== 'pairing' && time() >= (int) $stop['until'])) {
            return '';
        }
        $bundle = patcherly_oauth_load_bundle();
        return $bundle !== null && hash_equals($stop['token'], hash('sha256', (string) $bundle['refresh_token']))
            ? $stop['resume']
            : '';
    }
}

if (!function_exists('patcherly_oauth_guard_request')) {
    /**
     * Hook pre_http_request: block connector calls while they are stopped, and signed calls
     * that got no token (sign_request() leaves Authorization out). Pairing, sign-out and the
     * public health check pass.
     *
     * @param mixed $pre
     * @param mixed $args
     * @param mixed $url
     * @return mixed
     */
    function patcherly_oauth_guard_request($pre, $args, $url)
    {
        $headers = is_array($args['headers'] ?? null) ? $args['headers'] : [];
        if ($pre !== false) {
            return $pre;
        }
        if (isset($headers['Authorization'], $headers['X-Patcherly-Signature'])) {
            $blocked = patcherly_oauth_calls_stopped() !== '';
        } else {
            $blocked = !isset($headers['Authorization'])
                && ($headers['User-Agent'] ?? '') === patcherly_oauth_user_agent()
                && strpos((string) $url, '/v1/oauth/') === false;
        }
        return $blocked ? new WP_Error('patcherly_calls_stopped', 'Patcherly calls are stopped for this site.') : $pre;
    }
}

if (!function_exists('patcherly_oauth_read_stop')) {
    /**
     * Hook http_response: note a site_disabled answer to any signed call.
     *
     * @param mixed $response
     * @param mixed $args
     * @return mixed
     */
    function patcherly_oauth_read_stop($response, $args)
    {
        $headers = is_array($args['headers'] ?? null) ? $args['headers'] : [];
        if (isset($headers['Authorization'], $headers['X-Patcherly-Signature'])
            && (int) wp_remote_retrieve_response_code($response) === 401) {
            $answer = json_decode((string) wp_remote_retrieve_body($response), true);
            if (is_array($answer) && ($answer['detail'] ?? '') === 'site_disabled') {
                patcherly_oauth_stop_calls(
                    (string) preg_replace('/^Bearer /', '', (string) $headers['Authorization']),
                    (string) ($answer['resume'] ?? '')
                );
            }
        }
        return $response;
    }
}

if (function_exists('add_filter')) {
    add_filter('pre_http_request', 'patcherly_oauth_guard_request', 10, 3);
    add_filter('http_response', 'patcherly_oauth_read_stop', 10, 2);
}

if (!function_exists('patcherly_oauth_is_refresh_failed')) {
    /**
     * True when the OAuth refresh chain has been observed to be dead since
     * the last successful refresh / re-pair.
     *
     * Cheap on-disk read with no network I/O, safe to call from
     * render-time helpers like ``field_oauth_connection()``.
     */
    function patcherly_oauth_is_refresh_failed(): bool
    {
        $ts = get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_at', '');
        return is_numeric($ts) && (int) $ts > 0;
    }
}

if (!function_exists('patcherly_oauth_refresh_failed_at')) {
    /**
     * Return the UNIX timestamp of the last refresh failure, or ``0`` when
     * the chain is currently healthy. Companion of
     * ``patcherly_oauth_is_refresh_failed()`` for callers that want to
     * render "N hours ago" copy.
     */
    function patcherly_oauth_refresh_failed_at(): int
    {
        $ts = get_option(PATCHERLY_OAUTH_OPTION_PREFIX . 'refresh_failed_at', 0);
        return is_numeric($ts) ? (int) $ts : 0;
    }
}
