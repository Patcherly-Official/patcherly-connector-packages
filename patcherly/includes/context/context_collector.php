<?php
/**
 * WordPress Context Collector
 * 
 * Collects environment information for AI analysis:
 * - Server info (PHP version, OS, memory limits)
 * - WordPress version and configuration
 * - Active plugins and themes
 * - ACF fields (if Advanced Custom Fields is active)
 * - Custom post types and taxonomies
 * - WooCommerce status (if active)
 * - Database info
 */

if (!defined('ABSPATH')) {
    exit;
}

class Patcherly_ContextCollector {
    
    private $cache_dir;
    
    public function __construct() {
        if (function_exists('patcherly_context_cache_dir')) {
            if (function_exists('patcherly_ensure_storage_tree')) {
                patcherly_ensure_storage_tree();
            }
            $this->cache_dir = patcherly_context_cache_dir();
        } else {
            $upload_dir = wp_upload_dir();
            $this->cache_dir = rtrim(str_replace('\\', '/', $upload_dir['basedir']), '/') . '/patcherly/cache';
            wp_mkdir_p($this->cache_dir);
        }
        if (function_exists('patcherly_ensure_directory_protection')) {
            patcherly_ensure_directory_protection($this->cache_dir);
        }
    }

    /**
     * Write via WP_Filesystem with a 0640-style mask, falling back to file_put_contents
     * for early-boot / CLI paths. Direct chmod() is forbidden by WP.org guideline 8.
     */
    private function put_contents_safe(string $path, string $contents): bool {
        try {
            if (function_exists('WP_Filesystem')) {
                if (defined('ABSPATH') && file_exists(ABSPATH . 'wp-admin/includes/file.php')) {
                    require_once ABSPATH . 'wp-admin/includes/file.php';
                }
                if (function_exists('WP_Filesystem') && WP_Filesystem()) {
                    global $wp_filesystem;
                    if ($wp_filesystem) {
                        // FS_CHMOD_FILE & ~0066 strips world/group read+write - approximates 0640 on a 0644 install.
                        $mode = defined('FS_CHMOD_FILE') ? (FS_CHMOD_FILE & ~0066) : 0640;
                        if ($wp_filesystem->put_contents($path, $contents, $mode)) {
                            return true;
                        }
                    }
                }
            }
        } catch (\Throwable $e) {
            if (function_exists('patcherly_debug_log')) {
                patcherly_debug_log(__METHOD__ . ': ' . $e->getMessage());
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.PHP.NoSilencedErrors.Discouraged -- WP_Filesystem fallback for CLI / early-boot; silent failure lets save_context() drop the cache instead of aborting the AJAX request.
        $written = @file_put_contents($path, $contents);
        return $written !== false;
    }
    
    /**
     * Full context bundle. The consent layer in patcherly.php decides which mode to call
     * (Full = this method, Minimal = collect_minimal(), Off = no upload).
     */
    public function collect_all(): array {
        return [
            'server' => $this->collect_server_info(),
            'wordpress' => $this->collect_wordpress_info(),
            'plugins' => $this->collect_plugins(),
            'theme' => $this->collect_theme_info(),
            'acf' => $this->collect_acf_fields(),
            'custom_post_types' => $this->collect_custom_post_types(),
            'taxonomies' => $this->collect_taxonomies(),
            'woocommerce' => $this->collect_woocommerce_info(),
            'database' => $this->collect_database_info(),
            'collected_at' => current_time('mysql'),
            'wp_version' => get_bloginfo('version'),
            'context_mode' => 'full',
        ];
    }

    /**
     * Minimal context bundle: PHP/WP/DB versions only - enough for the AI to pick a language
     * model and version-aware advice, without leaking plugin lists or theme details.
     *
     * @return array<string,mixed>
     */
    public function collect_minimal(): array {
        $server  = $this->collect_server_info();
        $wp      = $this->collect_wordpress_info();
        $db      = $this->collect_database_info();
        return [
            'server' => [
                'php_version'        => $server['php_version']        ?? PHP_VERSION,
                'memory_limit'       => $server['memory_limit']       ?? '',
                'max_execution_time' => $server['max_execution_time'] ?? '',
            ],
            'wordpress' => [
                'version' => is_array($wp) ? ($wp['version'] ?? get_bloginfo('version')) : get_bloginfo('version'),
                'locale'  => is_array($wp) ? ($wp['locale']  ?? '') : '',
            ],
            'database' => [
                'engine'  => is_array($db) ? ($db['engine']  ?? '') : '',
                'version' => is_array($db) ? ($db['version'] ?? '') : '',
            ],
            'collected_at' => current_time('mysql'),
            'wp_version'   => get_bloginfo('version'),
            'context_mode' => 'minimal',
        ];
    }
    
    /**
     * Collect server information
     */
    private function collect_server_info(): array {
        $info = [
            'php_version' => PHP_VERSION,
            'php_sapi' => PHP_SAPI,
            'os' => PHP_OS,
            'memory_limit' => ini_get('memory_limit'),
            'max_execution_time' => ini_get('max_execution_time'),
            'upload_max_filesize' => ini_get('upload_max_filesize'),
            'post_max_size' => ini_get('post_max_size'),
        ];
        
        // Check if Python is available
        $info['python_available'] = false;
        $info['python_version'] = null;
        if (function_exists('exec')) {
            // Initialize before @exec: when exec is blocked (disable_functions,
            // open_basedir, etc.) PHP never sets $return_code and PHP 8+ warns.
            $output = [];
            $return_code = 1;
            // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_exec,WordPress.PHP.NoSilencedErrors.Discouraged -- optional runtime probe; failure must stay silent on shared hosts.
            @exec('python --version 2>&1', $output, $return_code);
            if ($return_code === 0 && !empty($output)) {
                $info['python_available'] = true;
                $info['python_version'] = $output[0] ?? null;
            }
        }
        
        // Check if Node.js is available
        $info['nodejs_available'] = false;
        $info['nodejs_version'] = null;
        if (function_exists('exec')) {
            $output = [];
            $return_code = 1;
            // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_exec,WordPress.PHP.NoSilencedErrors.Discouraged -- optional runtime probe; failure must stay silent on shared hosts.
            @exec('node --version 2>&1', $output, $return_code);
            if ($return_code === 0 && !empty($output)) {
                $info['nodejs_available'] = true;
                $info['nodejs_version'] = $output[0] ?? null;
            }
        }
        
        return $info;
    }
    
    /**
     * Collect WordPress information
     */
    private function collect_wordpress_info(): array {
        return [
            'version' => get_bloginfo('version'),
            'multisite' => is_multisite(),
            'language' => get_locale(),
            'timezone' => wp_timezone_string(),
            'site_url' => get_site_url(),
            'home_url' => get_home_url(),
            'wp_debug' => defined('WP_DEBUG') && WP_DEBUG,
            'wp_debug_log' => defined('WP_DEBUG_LOG') && WP_DEBUG_LOG,
            'wp_debug_display' => defined('WP_DEBUG_DISPLAY') && WP_DEBUG_DISPLAY,
        ];
    }
    
    /**
     * Collect active plugins
     */
    private function collect_plugins(): array {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        
        $all_plugins = get_plugins();
        $active_plugins = (array) get_option('active_plugins', []);
        if (is_multisite()) {
            $network_plugins = array_keys((array) get_site_option('active_sitewide_plugins', []));
            $active_plugins = array_unique(array_merge($active_plugins, $network_plugins));
        }
        
        $plugins = [];
        foreach ($active_plugins as $plugin_file) {
            if (isset($all_plugins[$plugin_file])) {
                $plugin_data = $all_plugins[$plugin_file];
                $plugins[] = [
                    'name' => $plugin_data['Name'],
                    'version' => $plugin_data['Version'],
                    'plugin_uri' => $plugin_data['PluginURI'],
                    'description' => $plugin_data['Description'],
                ];
            }
        }
        
        return $plugins;
    }
    
    /**
     * Collect theme information
     */
    private function collect_theme_info(): array {
        $theme = wp_get_theme();
        return [
            'name' => $theme->get('Name'),
            'version' => $theme->get('Version'),
            'author' => $theme->get('Author'),
            'description' => $theme->get('Description'),
            'template' => $theme->get_template(),
            'stylesheet' => $theme->get_stylesheet(),
            'parent_theme' => $theme->parent() ? $theme->parent()->get('Name') : null,
        ];
    }
    
    /**
     * Collect ACF fields (if Advanced Custom Fields is active)
     */
    private function collect_acf_fields(): array {
        if (!function_exists('acf_get_field_groups')) {
            return ['active' => false];
        }
        
        $field_groups = acf_get_field_groups();
        $fields = [];
        
        foreach ($field_groups as $group) {
            $group_fields = acf_get_fields($group['key']);
            if ($group_fields) {
                foreach ($group_fields as $field) {
                    $fields[] = [
                        'group' => $group['title'],
                        'name' => $field['name'],
                        'label' => $field['label'],
                        'type' => $field['type'],
                    ];
                }
            }
        }
        
        return [
            'active' => true,
            'field_groups_count' => count($field_groups),
            'fields' => $fields,
        ];
    }
    
    /**
     * Collect custom post types
     */
    private function collect_custom_post_types(): array {
        $post_types = get_post_types(['public' => true, '_builtin' => false], 'objects');
        $custom_types = [];
        
        foreach ($post_types as $post_type) {
            $custom_types[] = [
                'name' => $post_type->name,
                'label' => $post_type->label,
                'supports' => array_keys(get_all_post_type_supports($post_type->name)),
            ];
        }
        
        return $custom_types;
    }
    
    /**
     * Collect custom taxonomies
     */
    private function collect_taxonomies(): array {
        $taxonomies = get_taxonomies(['public' => true, '_builtin' => false], 'objects');
        $custom_taxonomies = [];
        
        foreach ($taxonomies as $taxonomy) {
            $custom_taxonomies[] = [
                'name' => $taxonomy->name,
                'label' => $taxonomy->label,
                'object_type' => $taxonomy->object_type,
            ];
        }
        
        return $custom_taxonomies;
    }
    
    /**
     * Collect WooCommerce information (if active)
     */
    private function collect_woocommerce_info(): array {
        if (!class_exists('WooCommerce')) {
            return ['active' => false];
        }
        
        return [
            'active' => true,
            'version' => defined('WC_VERSION') ? WC_VERSION : null,
            'currency' => get_woocommerce_currency(),
            'currency_symbol' => get_woocommerce_currency_symbol(),
            'shop_page_id' => wc_get_page_id('shop'),
            'cart_page_id' => wc_get_page_id('cart'),
            'checkout_page_id' => wc_get_page_id('checkout'),
        ];
    }
    
    /**
     * Collect database information
     */
    private function collect_database_info(): array {
        global $wpdb;
        
        return [
            'mysql_version' => $wpdb->db_version(),
            'charset' => $wpdb->charset,
            'collate' => $wpdb->collate,
            'table_prefix' => $wpdb->prefix,
        ];
    }
    
    /** Persist the full context bundle to wp-context.json + a slim wp-context-summary.json. */
    public function save_context(): bool {
        // Defence in depth - pair-gated callers also check, but this is the on-disk write.
        if (function_exists('patcherly_oauth_is_paired') && !patcherly_oauth_is_paired()) {
            return false;
        }

        $context = $this->collect_all();

        if (function_exists('patcherly_ensure_directory_protection')) {
            patcherly_ensure_directory_protection($this->cache_dir);
        }

        $full_context_file = $this->cache_dir . '/wp-context.json';
        $result1 = $this->put_contents_safe($full_context_file, wp_json_encode($context, JSON_PRETTY_PRINT));

        $server_context = [
            'server' => $context['server'],
            'collected_at' => $context['collected_at'],
        ];
        $server_context_file = $this->cache_dir . '/server-context.json';
        $result2 = $this->put_contents_safe($server_context_file, wp_json_encode($server_context, JSON_PRETTY_PRINT));

        return $result1 && $result2;
    }

    /**
     * Load context from JSON files
     */
    public function load_context(): ?array {
        $context_file = $this->cache_dir . '/wp-context.json';
        if (!file_exists($context_file)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading our own JSON cache.
        $content = file_get_contents($context_file);
        return json_decode($content, true);
    }
    
    /**
     * Check if context has changed since last collection
     */
    public function has_changed(): bool {
        $old_context = $this->load_context();
        if (!$old_context) {
            return true; // No previous context, consider it changed
        }
        
        $new_context = $this->collect_all();
        
        // Compare key fields that indicate changes
        $key_fields = ['plugins', 'theme', 'acf', 'custom_post_types', 'taxonomies'];
        
        foreach ($key_fields as $field) {
            $old_value = $old_context[$field] ?? null;
            $new_value = $new_context[$field] ?? null;
            
            if (json_encode($old_value) !== json_encode($new_value)) {
                return true;
            }
        }
        
        return false;
    }

    // Canonical connector parity aliases (non-breaking).
    public function collectAll(): array {
        return $this->collect_all();
    }

    public function saveContext(): bool {
        return $this->save_context();
    }

    public function loadContext(): ?array {
        return $this->load_context();
    }

    public function hasChanged(): bool {
        return $this->has_changed();
    }
}

