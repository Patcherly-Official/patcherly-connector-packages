<?php
/**
 * WP_Filesystem-first file writes for patch apply and backup restore, and what makes
 * visitors' browsers fetch a script again once it changed.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!function_exists('patcherly_maybe_bootstrap_wp_filesystem')) {
    function patcherly_maybe_bootstrap_wp_filesystem(): bool {
        if (!function_exists('WP_Filesystem')) {
            if (!defined('ABSPATH') || !file_exists(ABSPATH . 'wp-admin/includes/file.php')) {
                return false;
            }
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        global $wp_filesystem;
        if (is_object($wp_filesystem)) {
            return true;
        }
        return (bool) WP_Filesystem();
    }
}

if (!function_exists('patcherly_fs_can_write_file')) {
    /**
     * True when PHP can open $path for writing (or create it).
     *
     * Prefer this over is_writable() on managed/NAS hosts (WP Engine, etc.) where
     * is_writable() can be a false positive and a later copy() still emits
     * "Permission denied" into debug.log.
     */
    function patcherly_fs_can_write_file(string $path): bool {
        if ($path === '') {
            return false;
        }
        if (file_exists($path)) {
            if (!is_file($path)) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged -- silent writability probe; avoids WP_Filesystem::copy warnings.
            $fp = @fopen($path, 'r+b');
            if (!is_resource($fp)) {
                return false;
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($fp);
            return true;
        }
        $dir = dirname($path);
        if ($dir === '' || !is_dir($dir)) {
            return false;
        }
        $probe = $dir . '/.patcherly-write-probe-' . (string) getmypid();
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged -- silent create probe in destination dir.
        $fp = @fopen($probe, 'xb');
        if (!is_resource($fp)) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        fclose($fp);
        if (function_exists('wp_delete_file')) {
            wp_delete_file($probe);
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.PHP.NoSilencedErrors.Discouraged
            @unlink($probe);
        }
        return true;
    }
}

/** Plugin and theme scripts whose address carries the file time (see refresh_reported_script_url). */
if (!defined('PATCHERLY_FOLLOWED_SCRIPTS_OPTION')) {
    define('PATCHERLY_FOLLOWED_SCRIPTS_OPTION', 'patcherly_browser_error_files');
    define('PATCHERLY_FOLLOWED_SCRIPTS_MAX', 200);
    /** Set when such a script changed: cached pages still print its old address. */
    define('PATCHERLY_PURGE_PAGES_OPTION', 'patcherly_purge_page_cache');
}

if (!function_exists('patcherly_script_is_patchable')) {
    /** A plugin or theme script that is not a compressed copy. */
    function patcherly_script_is_patchable(string $path): bool {
        require_once dirname(__DIR__) . '/monitoring/path_extract.php';
        return substr($path, -3) === '.js' && substr($path, -7) !== '.min.js' && patcherly_path_is_eligible_wp_app($path);
    }
}

if (!function_exists('patcherly_script_key')) {
    /** One spelling per file, whatever links or slashes the path goes through. */
    function patcherly_script_key(string $path): string {
        $real = realpath($path);
        return str_replace('\\', '/', $real !== false ? $real : $path);
    }
}

if (!function_exists('patcherly_follow_script')) {
    /**
     * Put the file time in the address of a script from now on.
     *
     * Browsers and CDNs keep a script for weeks while its address stays the same. A changed
     * file always gets a place in the list; a reported one only while there is room, so
     * reports can't push out a fixed file.
     */
    function patcherly_follow_script(string $path, bool $changed): void {
        $key = patcherly_script_key($path);
        $files = (array) get_option(PATCHERLY_FOLLOWED_SCRIPTS_OPTION, []);
        if (!$changed && (isset($files[$key]) || count($files) >= PATCHERLY_FOLLOWED_SCRIPTS_MAX)) {
            return;
        }
        unset($files[$key]);
        $files[$key] = 1;
        update_option(PATCHERLY_FOLLOWED_SCRIPTS_OPTION, array_slice($files, -PATCHERLY_FOLLOWED_SCRIPTS_MAX, null, true));
        if ($changed) {
            update_option(PATCHERLY_PURGE_PAGES_OPTION, '1');
        }
    }
}

if (!function_exists('patcherly_purge_page_cache')) {
    /** Empty the page cache of the common cache plugins and hosts, so pages print the new address. */
    function patcherly_purge_page_cache(): void {
        $purgers = [
            'rocket_clean_domain',                    // WP Rocket
            'w3tc_flush_posts',                       // W3 Total Cache
            'wp_cache_clear_cache',                   // WP Super Cache
            'wpfc_clear_all_cache',                   // WP Fastest Cache
            'sg_cachepress_purge_cache',              // SiteGround
            'pantheon_wp_clear_edge_all',             // Pantheon
            ['WpeCommon', 'purge_varnish_cache'],     // WP Engine
        ];
        // Cache Enabler, LiteSpeed, Breeze (Cloudways), Nginx Helper: nothing happens when absent.
        foreach (['cache_enabler_clear_complete_cache', 'litespeed_purge_all', 'breeze_clear_all_cache', 'rt_nginx_helper_purge_all'] as $hook) {
            $purgers[] = static function () use ($hook): void {
                // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- hooks of the cache plugins themselves.
                do_action($hook);
            };
        }
        foreach ($purgers as $purge) {
            try {
                if (is_callable($purge)) {
                    $purge();
                }
            } catch (\Throwable $e) {
                if (function_exists('patcherly_debug_log')) {
                    patcherly_debug_log(__FUNCTION__ . ': ' . $e->getMessage());
                }
            }
        }
    }
}

if (!function_exists('patcherly_write_file_contents')) {
    /**
     * Write bytes to an absolute path; prefers WP_Filesystem when available.
     * Keeps the file's mode, and drops the old copy PHP may hold in OPcache or browsers in their cache.
     */
    function patcherly_write_file_contents(string $path, string $contents): bool {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        if (!patcherly_fs_can_write_file($path)) {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log(__FUNCTION__ . ': path not writable ' . $path);
            }
            return false;
        }
        $ok = false;
        if (patcherly_maybe_bootstrap_wp_filesystem()) {
            $mode = file_exists($path) ? (fileperms($path) & 0777) : (defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644);
            global $wp_filesystem;
            $ok = is_object($wp_filesystem) && $wp_filesystem->put_contents($path, $contents, $mode);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.PHP.NoSilencedErrors.Discouraged -- WP_Filesystem fallback; silent on permission denied.
        $ok = $ok || @file_put_contents($path, $contents) !== false;
        if ($ok && function_exists('wp_opcache_invalidate')) {
            wp_opcache_invalidate($path, true);
        }
        if ($ok && patcherly_script_is_patchable($path)) {
            patcherly_follow_script($path, true);
        } elseif ($ok && preg_match('/wp_(?:enqueue|register)_script\s*\(/', $contents)) {
            update_option(PATCHERLY_PURGE_PAGES_OPTION, '1'); // Cached pages load the scripts of before.
        }
        if (!$ok && function_exists('patcherly_debug_log')) {
            patcherly_debug_log(__FUNCTION__ . ': failed to write ' . $path);
        }
        return $ok;
    }
}

if (!function_exists('patcherly_copy_file')) {
    /**
     * Copy a file for MU-plugin install / refresh.
     *
     * Never uses WP_Filesystem_Direct::copy() - that calls PHP copy() without @
     * and floods debug.log with Permission denied on locked mu-plugins (WP Engine
     * NAS, deploy-owned files). Read + put_contents (already @fopen) instead.
     */
    function patcherly_copy_file(string $src, string $dest): bool {
        if (!is_readable($src)) {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log(__FUNCTION__ . ': source not readable ' . $src);
            }
            return false;
        }
        $dest_dir = dirname($dest);
        if (!is_dir($dest_dir)) {
            wp_mkdir_p($dest_dir);
        }
        if (!is_dir($dest_dir) || !patcherly_fs_can_write_file($dest)) {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log(__FUNCTION__ . ': destination not writable ' . $dest);
            }
            return false;
        }
        $contents = false;
        if (patcherly_maybe_bootstrap_wp_filesystem()) {
            global $wp_filesystem;
            if (is_object($wp_filesystem)) {
                $contents = $wp_filesystem->get_contents($src);
            }
        }
        if (!is_string($contents) || $contents === '') {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged -- read bundled MU source; silent fallback.
            $contents = @file_get_contents($src);
        }
        if (!is_string($contents) || $contents === '') {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log(__FUNCTION__ . ': failed to read source ' . $src);
            }
            return false;
        }
        $ok = patcherly_write_file_contents($dest, $contents);
        if (!$ok && function_exists('patcherly_debug_log')) {
            patcherly_debug_log(__FUNCTION__ . ': failed to copy ' . $src . ' -> ' . $dest);
        }
        return $ok;
    }
}
