<?php
/**
 * Install/update the Patcherly Rescue MU-plugin and wp-config bootstrap helpers.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('PATCHERLY_RESCUE_MU_FILENAME')) {
    define('PATCHERLY_RESCUE_MU_FILENAME', '000-patcherly-rescue.php');
}

if (!defined('PATCHERLY_RESCUE_OPTION_MU_VERSION')) {
    define('PATCHERLY_RESCUE_OPTION_MU_VERSION', 'patcherly_rescue_mu_version');
}

if (!defined('PATCHERLY_RESCUE_OPTION_MU_FAILED')) {
    define('PATCHERLY_RESCUE_OPTION_MU_FAILED', 'patcherly_rescue_mu_failed');
}

if (!defined('PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION')) {
    // Plugin version for which auto MU refresh already failed (avoid per-request retries).
    define('PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION', 'patcherly_rescue_mu_refresh_skip_version');
}

if (!defined('PATCHERLY_RESCUE_OPTION_MU_OPT_IN')) {
    define('PATCHERLY_RESCUE_OPTION_MU_OPT_IN', 'patcherly_rescue_mu_opt_in');
}

if (!defined('PATCHERLY_RESCUE_OPTION_WPCONFIG_AUTOWRITE')) {
    define('PATCHERLY_RESCUE_OPTION_WPCONFIG_AUTOWRITE', 'patcherly_rescue_wpconfig_autowrite');
}

if (!defined('PATCHERLY_RESCUE_WPCONFIG_START')) {
    define('PATCHERLY_RESCUE_WPCONFIG_START', '// PATCHERLY RESCUE LOG START');
}

if (!defined('PATCHERLY_RESCUE_WPCONFIG_END')) {
    define('PATCHERLY_RESCUE_WPCONFIG_END', '// PATCHERLY RESCUE LOG END');
}

if (!function_exists('patcherly_rescue_mu_source_path')) {
    function patcherly_rescue_mu_source_path(): string {
        if (function_exists('patcherly_plugin_path')) {
            $from_main = patcherly_plugin_path('rescue/patcherly-rescue.php');
            if ($from_main !== '' && is_readable($from_main)) {
                return $from_main;
            }
        }
        return dirname(__FILE__) . '/patcherly-rescue.php';
    }
}

if (!function_exists('patcherly_rescue_mu_target_dir')) {
    function patcherly_rescue_mu_target_dir(): string {
        if (defined('WPMU_PLUGIN_DIR') && is_string(WPMU_PLUGIN_DIR) && WPMU_PLUGIN_DIR !== '') {
            return rtrim(WPMU_PLUGIN_DIR, '/\\');
        }
        return rtrim(WP_CONTENT_DIR, '/\\') . '/mu-plugins';
    }
}

if (!function_exists('patcherly_rescue_mu_target_path')) {
    function patcherly_rescue_mu_target_path(): string {
        return patcherly_rescue_mu_target_dir() . '/' . PATCHERLY_RESCUE_MU_FILENAME;
    }
}

if (!function_exists('patcherly_rescue_mu_installed')) {
    function patcherly_rescue_mu_installed(): bool {
        $path = patcherly_rescue_mu_target_path();
        return is_readable($path) && filesize($path) > 0;
    }
}

if (!function_exists('patcherly_rescue_plugin_version')) {
    function patcherly_rescue_plugin_version(): string {
        if (!function_exists('patcherly_plugin_header_data')) {
            return '';
        }
        $header = patcherly_plugin_header_data();
        return is_array($header) ? trim((string) ($header['version'] ?? '')) : '';
    }
}

if (!function_exists('patcherly_rescue_mu_needs_refresh')) {
    /**
     * True when the main plugin version changed and Rescue MU should be re-copied.
     */
    function patcherly_rescue_mu_needs_refresh(): bool {
        if (get_option(PATCHERLY_RESCUE_OPTION_MU_OPT_IN, '1') !== '1') {
            return false;
        }
        $current = patcherly_rescue_plugin_version();
        if ($current === '') {
            return false;
        }
        $recorded = trim((string) get_option(PATCHERLY_RESCUE_OPTION_MU_VERSION, ''));
        if ($recorded === '' && !patcherly_rescue_mu_installed()) {
            return false;
        }
        return $recorded !== $current;
    }
}

if (!function_exists('patcherly_maybe_refresh_rescue_mu_on_version_change')) {
    /**
     * Re-copy Rescue MU sources when the connector version bumps (overwrite if present).
     *
     * On permission-denied hosts, a failed overwrite must not retry on every
     * ``plugins_loaded`` (that re-emits PHP Warnings into debug.log). Skip further
     * auto-refresh for the current plugin version until an admin reinstalls or
     * the version bumps again. An administrator in wp-admin tries again, at most every
     * 10 minutes: WP Engine lets files change only in their requests.
     */
    function patcherly_maybe_refresh_rescue_mu_on_version_change(): void {
        if (!patcherly_rescue_mu_needs_refresh()) {
            return;
        }
        $current = patcherly_rescue_plugin_version();
        if ($current === '') {
            return;
        }
        $skip_for = trim((string) get_option(PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION, ''));
        if ($skip_for !== '' && $skip_for === $current) {
            $retry_key = 'patcherly_rescue_mu_admin_retry';
            if (!is_admin() || get_transient($retry_key) || !current_user_can('activate_plugins')) {
                return;
            }
            set_transient($retry_key, 1, 10 * MINUTE_IN_SECONDS);
        }
        $result = patcherly_install_rescue_mu_plugin();
        if (!empty($result['ok'])) {
            delete_option(PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION);
            return;
        }
        update_option(PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION, $current, false);
        if (function_exists('patcherly_debug_log')) {
            $msg = isset($result['message']) ? (string) $result['message'] : 'unknown';
            patcherly_debug_log(
                'patcherly_maybe_refresh_rescue_mu_on_version_change: install failed for v'
                . $current . ' - ' . $msg . ' (next try: an administrator in wp-admin, a new version or a manual reinstall)'
            );
        }
    }
}

if (!function_exists('patcherly_rescue_harden_debug_output')) {
    /**
     * Keep Patcherly-managed debug logging off-screen; log fatals only.
     *
     * WordPress wp_debug_mode() resets error_reporting to E_ALL when WP_DEBUG
     * is true, so deprecations/notices would otherwise flood debug.log and, on
     * hosts that leave display_errors On, appear in wp-admin / frontend.
     * Call after wp_debug_mode (MU boot and main plugin load).
     */
    function patcherly_rescue_harden_debug_output(): void {
        $display_off = defined('WP_DEBUG_DISPLAY') && WP_DEBUG_DISPLAY === false;
        $managed = defined('PATCHERLY_WPCONFIG_DEBUG') && PATCHERLY_WPCONFIG_DEBUG;
        if (!$display_off && !$managed) {
            return;
        }
        // phpcs:ignore WordPress.PHP.IniSet.display_errors_Disallowed,WordPress.PHP.NoSilencedErrors.Discouraged -- intentional: Patcherly snippet must never surface PHP noise on-screen.
        @ini_set('display_errors', '0');
        // phpcs:ignore WordPress.PHP.IniSet.Risky,WordPress.PHP.NoSilencedErrors.Discouraged
        @ini_set('display_startup_errors', '0');
        if (!$managed) {
            return;
        }
        // Fatals / parse / recoverable only - no Deprecated, Notice, Warning, Strict.
        error_reporting(
            E_ERROR
            | E_PARSE
            | E_CORE_ERROR
            | E_COMPILE_ERROR
            | E_USER_ERROR
            | E_RECOVERABLE_ERROR
        );
    }
}

if (!function_exists('patcherly_rescue_wpconfig_snippet')) {
    function patcherly_rescue_wpconfig_snippet(): string {
        // Codex-aligned: WP_DEBUG_DISPLAY false alone does not always suppress
        // on-screen notices (hosts may leave display_errors=On; wp_debug_mode
        // ini_set can be a no-op). Force display off; PATCHERLY_WPCONFIG_DEBUG
        // lets Rescue/main clamp error_reporting to fatals after wp_debug_mode.
        return PATCHERLY_RESCUE_WPCONFIG_START . "\n"
            . "define( 'WP_DEBUG', true );\n"
            . "define( 'WP_DEBUG_LOG', true );\n"
            . "define( 'WP_DEBUG_DISPLAY', false );\n"
            . "if ( ! defined( 'PATCHERLY_WPCONFIG_DEBUG' ) ) {\n"
            . "\tdefine( 'PATCHERLY_WPCONFIG_DEBUG', true );\n"
            . "}\n"
            . "@ini_set( 'display_errors', 0 );\n"
            . "@ini_set( 'display_startup_errors', 0 );\n"
            . PATCHERLY_RESCUE_WPCONFIG_END;
    }
}

if (!function_exists('patcherly_rescue_wpconfig_path')) {
    function patcherly_rescue_wpconfig_path(): string {
        if (!defined('ABSPATH')) {
            return '';
        }
        $primary = ABSPATH . 'wp-config.php';
        if (is_readable($primary)) {
            return $primary;
        }
        // Common layout: wp-config.php one level above the web root.
        $parent = dirname(rtrim(ABSPATH, '/\\')) . DIRECTORY_SEPARATOR . 'wp-config.php';
        if (is_readable($parent)) {
            return $parent;
        }
        return $primary;
    }
}

if (!function_exists('patcherly_rescue_wpconfig_status')) {
    /**
     * @return string present|manual|missing|unreadable
     */
    function patcherly_rescue_wpconfig_status(): string {
        $path = patcherly_rescue_wpconfig_path();
        if ($path === '' || !is_readable($path)) {
            return 'unreadable';
        }
        $content = (string) @file_get_contents($path);
        if (strpos($content, PATCHERLY_RESCUE_WPCONFIG_START) !== false) {
            return 'present';
        }
        if (preg_match("/define\s*\(\s*['\"]WP_DEBUG_LOG['\"]\s*,\s*true\s*\)/i", $content)) {
            return 'manual';
        }
        if (preg_match("/@?ini_set\s*\(\s*['\"]log_errors['\"]\s*,\s*['\"]?(?:On|1|true)['\"]?\s*\)/i", $content)) {
            return 'manual';
        }
        if (preg_match("/@?ini_set\s*\(\s*['\"]error_log['\"]\s*,/i", $content)) {
            return 'manual';
        }
        return 'missing';
    }
}

if (!function_exists('patcherly_rescue_wpconfig_strip_markers_only')) {
    /**
     * Remove only // PATCHERLY RESCUE LOG START…END blocks.
     * Does not delete operator WP_DEBUG / ini_set lines outside the markers.
     */
    function patcherly_rescue_wpconfig_strip_markers_only(string $content): string {
        $lines = preg_split("/\r\n|\n|\r/", $content);
        if (!is_array($lines)) {
            return $content;
        }
        $out = [];
        $in_patcherly = false;
        foreach ($lines as $line) {
            if (strpos($line, PATCHERLY_RESCUE_WPCONFIG_START) !== false) {
                $in_patcherly = true;
                continue;
            }
            if ($in_patcherly) {
                if (strpos($line, PATCHERLY_RESCUE_WPCONFIG_END) !== false) {
                    $in_patcherly = false;
                }
                continue;
            }
            $out[] = $line;
        }
        return implode("\n", $out);
    }
}

if (!function_exists('patcherly_rescue_wpconfig_strip_conflicts')) {
    /**
     * Remove Patcherly snippet blocks and conflicting WP_DEBUG / ini_set logging lines
     * so the canonical Patcherly snippet can be re-applied.
     */
    function patcherly_rescue_wpconfig_strip_conflicts(string $content): string {
        $content = patcherly_rescue_wpconfig_strip_markers_only($content);
        $lines = preg_split("/\r\n|\n|\r/", $content);
        if (!is_array($lines)) {
            return $content;
        }
        $out = [];
        foreach ($lines as $line) {
            if (preg_match("/^\s*define\s*\(\s*['\"]WP_DEBUG(?:_LOG|_DISPLAY)?['\"]/i", $line)) {
                continue;
            }
            if (preg_match("/@?ini_set\s*\(\s*['\"](?:log_errors|error_log|display_errors)['\"]/i", $line)) {
                continue;
            }
            $out[] = $line;
        }
        return implode("\n", $out);
    }
}

if (!function_exists('patcherly_rescue_wpconfig_remove_snippet')) {
    /**
     * Best-effort remove of the Patcherly rescue log snippet from wp-config.php.
     *
     * @return array{ok:bool,status:string,message:string}
     */
    function patcherly_rescue_wpconfig_remove_snippet(): array {
        if (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS) {
            return ['ok' => false, 'status' => 'skipped', 'message' => 'DISALLOW_FILE_MODS'];
        }
        $path = patcherly_rescue_wpconfig_path();
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
        if ($path === '' || !is_readable($path) || !is_writable($path)) {
            return ['ok' => false, 'status' => 'skipped', 'message' => 'wp-config.php not writable'];
        }
        $content = (string) file_get_contents($path);
        if (strpos($content, PATCHERLY_RESCUE_WPCONFIG_START) === false) {
            return ['ok' => true, 'status' => 'absent', 'message' => 'No Patcherly snippet'];
        }
        $updated = patcherly_rescue_wpconfig_strip_markers_only($content);
        if (!function_exists('patcherly_write_file_contents')) {
            $fs = function_exists('patcherly_plugin_path') ? patcherly_plugin_path('filesystem_helpers.php') : '';
            if ($fs !== '' && is_readable($fs)) {
                require_once $fs;
            }
        }
        $written = function_exists('patcherly_write_file_contents')
            ? patcherly_write_file_contents($path, $updated)
            : (@file_put_contents($path, $updated) !== false);
        if (!$written) {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log('patcherly_rescue_wpconfig_remove_snippet: write failed for ' . $path);
            }
            return ['ok' => false, 'status' => 'failed', 'message' => 'Write failed'];
        }
        return ['ok' => true, 'status' => 'removed', 'message' => 'Snippet removed'];
    }
}

if (!function_exists('patcherly_rescue_wpconfig_insert_snippet')) {
    function patcherly_rescue_wpconfig_insert_snippet(string $content, string $snippet): string {
        $content = rtrim($content) . "\n";
        $needle = "/* That's all, stop editing!";
        $pos = strpos($content, $needle);
        if ($pos === false) {
            $needle = "require_once";
            $pos = strrpos($content, $needle);
        }
        if ($pos === false) {
            return $content . "\n" . $snippet . "\n";
        }
        return substr($content, 0, $pos) . $snippet . "\n" . substr($content, $pos);
    }
}

if (!function_exists('patcherly_rescue_try_wpconfig_autowrite')) {
    /**
     * @return array{ok:bool,status:string,message:string}
     */
    function patcherly_rescue_try_wpconfig_autowrite(): array {
        $autowrite = get_option(PATCHERLY_RESCUE_OPTION_WPCONFIG_AUTOWRITE, '0') === '1';
        if (!$autowrite) {
            return ['ok' => false, 'status' => 'skipped', 'message' => 'Autowrite disabled'];
        }
        if (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS) {
            return ['ok' => false, 'status' => 'autowrite_failed', 'message' => 'DISALLOW_FILE_MODS'];
        }
        $path = patcherly_rescue_wpconfig_path();
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- install-time wp-config writability probe.
        if ($path === '' || !is_readable($path) || !is_writable($path)) {
            return ['ok' => false, 'status' => 'autowrite_failed', 'message' => 'wp-config.php not writable'];
        }
        $content = (string) file_get_contents($path);
        $content = patcherly_rescue_wpconfig_strip_conflicts($content);
        $snippet = "\n" . patcherly_rescue_wpconfig_snippet() . "\n";
        $updated = patcherly_rescue_wpconfig_insert_snippet($content, $snippet);
        if (!function_exists('patcherly_write_file_contents')) {
            $fs = function_exists('patcherly_plugin_path') ? patcherly_plugin_path('filesystem_helpers.php') : '';
            if ($fs !== '' && is_readable($fs)) {
                require_once $fs;
            }
        }
        $written = function_exists('patcherly_write_file_contents')
            ? patcherly_write_file_contents($path, $updated)
            : (@file_put_contents($path, $updated) !== false);
        if (!$written) {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log('patcherly_rescue_try_wpconfig_autowrite: write failed for ' . $path);
            }
            return ['ok' => false, 'status' => 'autowrite_failed', 'message' => 'Write failed'];
        }
        return ['ok' => true, 'status' => 'present', 'message' => 'Snippet applied'];
    }
}

if (!function_exists('patcherly_install_rescue_mu_plugin')) {
    /**
     * @return array{ok:bool,message:string}
     */
    function patcherly_install_rescue_mu_plugin(): array {
        if (get_option(PATCHERLY_RESCUE_OPTION_MU_OPT_IN, '1') !== '1') {
            return ['ok' => false, 'message' => 'Rescue MU-plugin install requires opt-in in Settings → Advanced'];
        }
        if (defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS) {
            update_option(PATCHERLY_RESCUE_OPTION_MU_FAILED, '1', false);
            return ['ok' => false, 'message' => 'DISALLOW_FILE_MODS prevents MU install'];
        }
        if (function_exists('patcherly_persist_plugin_root')) {
            patcherly_persist_plugin_root();
        }
        $src = patcherly_rescue_mu_source_path();
        if (!is_readable($src)) {
            update_option(PATCHERLY_RESCUE_OPTION_MU_FAILED, '1', false);
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log('patcherly_install_rescue_mu_plugin: source missing ' . $src);
            }
            return ['ok' => false, 'message' => 'Rescue source file missing'];
        }
        $dir = patcherly_rescue_mu_target_dir();
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        if (!function_exists('patcherly_fs_can_write_file')) {
            $fs = function_exists('patcherly_plugin_path') ? patcherly_plugin_path('filesystem_helpers.php') : '';
            if ($fs !== '' && is_readable($fs)) {
                require_once $fs;
            }
        }
        $dest = patcherly_rescue_mu_target_path();
        // Prefer fopen probe over is_writable() - NAS/managed hosts (WP Engine) often
        // report writable then fail on copy() with a PHP Warning in debug.log.
        $can_write = function_exists('patcherly_fs_can_write_file')
            ? patcherly_fs_can_write_file($dest)
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- fallback when helpers not loaded.
            : (is_dir($dir) && is_writable($dir) && (!file_exists($dest) || is_writable($dest)));
        if (!$can_write) {
            update_option(PATCHERLY_RESCUE_OPTION_MU_FAILED, '1', false);
            return [
                'ok' => false,
                'message' => 'Rescue MU-plugin path is not writable (check permissions on wp-content/mu-plugins/000-patcherly-rescue.php)',
            ];
        }
        if (!function_exists('patcherly_copy_file')) {
            $fs = function_exists('patcherly_plugin_path') ? patcherly_plugin_path('filesystem_helpers.php') : '';
            if ($fs !== '' && is_readable($fs)) {
                require_once $fs;
            }
        }
        $copied = function_exists('patcherly_copy_file') ? patcherly_copy_file($src, $dest) : false;
        if (!$copied) {
            update_option(PATCHERLY_RESCUE_OPTION_MU_FAILED, '1', false);
            return ['ok' => false, 'message' => 'Failed to copy rescue MU-plugin'];
        }
        delete_option(PATCHERLY_RESCUE_OPTION_MU_FAILED);
        if (defined('PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION')) {
            delete_option(PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION);
        }
        $version = '0.0.0';
        if (function_exists('patcherly_plugin_header_data')) {
            $header = patcherly_plugin_header_data();
            if (is_array($header) && !empty($header['version'])) {
                $version = (string) $header['version'];
            }
        }
        update_option(PATCHERLY_RESCUE_OPTION_MU_VERSION, $version, false);
        if (function_exists('patcherly_ensure_storage_tree')) {
            patcherly_ensure_storage_tree();
        }
        return ['ok' => true, 'message' => 'Rescue MU-plugin installed'];
    }
}

if (!function_exists('patcherly_uninstall_rescue_mu_plugin')) {
    function patcherly_uninstall_rescue_mu_plugin(): void {
        $dest = patcherly_rescue_mu_target_path();
        if (is_file($dest)) {
            wp_delete_file($dest);
        }
        delete_option(PATCHERLY_RESCUE_OPTION_MU_VERSION);
        delete_option(PATCHERLY_RESCUE_OPTION_MU_FAILED);
        if (defined('PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION')) {
            delete_option(PATCHERLY_RESCUE_OPTION_MU_REFRESH_SKIP_VERSION);
        }
    }
}

if (!function_exists('patcherly_rescue_local_status')) {
    /**
     * Local rescue snapshot for connector status UI.
     *
     * @return array<string,mixed>
     */
    function patcherly_rescue_local_status(): array {
        $emergency = function_exists('patcherly_emergency_log_path')
            ? patcherly_emergency_log_path()
            : '';
        $em_writable = false;
        if ($emergency !== '') {
            $parent = dirname($emergency);
            if (!is_dir($parent) && function_exists('patcherly_ensure_storage_tree')) {
                patcherly_ensure_storage_tree();
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- emergency log path writability probe.
            $em_writable = is_writable($parent) || (file_exists($emergency) && is_writable($emergency));
        }
        $state_path = function_exists('patcherly_rescue_state_path') ? patcherly_rescue_state_path() : '';
        $last_poll = 0;
        if ($state_path !== '' && is_readable($state_path)) {
            $raw = json_decode((string) file_get_contents($state_path), true);
            if (is_array($raw) && isset($raw['last_rescue_poll_at'])) {
                $last_poll = (int) $raw['last_rescue_poll_at'];
            }
        }
        return [
            'mu_opt_in' => get_option(PATCHERLY_RESCUE_OPTION_MU_OPT_IN, '1') === '1',
            'mu_installed' => $mu_installed = patcherly_rescue_mu_installed(),
            'mu_version' => (string) get_option(PATCHERLY_RESCUE_OPTION_MU_VERSION, ''),
            // Only surface failure when the MU is actually missing - a later
            // successful install (or manual copy) must not keep a stale failed flag.
            'mu_install_failed' => (!$mu_installed && get_option(PATCHERLY_RESCUE_OPTION_MU_FAILED, '') === '1'),
            'emergency_log_path' => function_exists('patcherly_emergency_log_path') ? 'wp-content/uploads/patcherly/emergency.log' : '',
            'emergency_log_writable' => $em_writable,
            'wp_config_bootstrap' => patcherly_rescue_wpconfig_status(),
            'last_rescue_poll_at' => $last_poll > 0 ? gmdate('c', $last_poll) : null,
        ];
    }
}

if (!function_exists('patcherly_post_pair_rescue_setup')) {
    /**
     * Run after successful OAuth pairing - storage tree only; MU/wp-config require explicit opt-in.
     *
     * @return array<string,mixed>
     */
    function patcherly_post_pair_rescue_setup(): array {
        if (function_exists('patcherly_persist_plugin_root')) {
            patcherly_persist_plugin_root();
        }
        if (function_exists('patcherly_ensure_storage_tree')) {
            patcherly_ensure_storage_tree();
        }
        return ['rescue' => patcherly_rescue_local_status()];
    }
}
