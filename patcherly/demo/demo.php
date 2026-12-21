<?php
/**
 * Patcherly Demo Mode loader (v1.49.x - fully self-contained).
 *
 * Mounts a mocked Errors page under the "Demo (explore)" submenu so a
 * brand-new operator can see what Patcherly looks like without first
 * pairing the site. The demo:
 *   - reads its dataset from `demo/demo_data.json` (bundled),
 *   - mutates state ONLY in `sessionStorage` (per-tab),
 *   - performs ZERO real `wp_remote_*` / admin-ajax / database calls.
 *
 * Off-switch hierarchy:
 *   1. Default (recommended for most operators) - leave demo/ on disk
 *      and untick "Show the Demo submenu" in Patcherly → Advanced
 *      settings. The `OPTION_DEMO_ENABLED` toggle (default `'0'`) gates
 *      both the `add_submenu_page()` registration in
 *      `register_settings_page()` AND the defensive re-check inside
 *      `render_demo_page_entry()`, so the submenu disappears AND any
 *      stale `?page=patcherly-demo` bookmark lands on a friendly hint.
 *      This is the only off-switch that survives plugin auto-updates.
 *      Contract test: `tests/test-demo-submenu-gate.php`.
 *   2. Removal at distribution time - strip the demo before publishing
 *      by deleting the demo/ folder AND the three Demo-aware blocks in
 *      patcherly.php: the `OPTION_DEMO_ENABLED`-gated `add_submenu_page()`
 *      call, the `elseif ($page === 'patcherly-demo')` branch in
 *      `enqueue_assets()`, and the `render_demo_page_entry()` method.
 *      The Advanced-settings toggle (`field_demo_enabled` + its
 *      `register_setting`) can stay or go - with the demo files gone
 *      it's a harmless no-op, but pruning it keeps the UI honest.
 *
 * The self-contained contract (no I/O, no globals) is locked by
 * `tests/test-demo-self-contained.php`. The off-switch contract at (1)
 * is locked by `tests/test-demo-submenu-gate.php`.
 */

if (!defined('ABSPATH')) { exit; }

if (!function_exists('patcherly_demo_format_dataset_datetimes')) {
    /**
     * Format Detected timestamps for wp-admin display (site timezone + date/time prefs).
     *
     * @param array<string, mixed> $dataset Decoded demo_data.json root object.
     * @return array<string, mixed>
     */
    function patcherly_demo_format_dataset_datetimes(array $dataset): array {
        if (empty($dataset['errors']) || !is_array($dataset['errors']) || !function_exists('patcherly_format_api_datetime_for_display')) {
            return $dataset;
        }
        foreach ($dataset['errors'] as $idx => $row) {
            if (!is_array($row) || !array_key_exists('created_at', $row)) {
                continue;
            }
            $dataset['errors'][$idx]['created_at'] = patcherly_format_api_datetime_for_display($row['created_at']);
        }
        return $dataset;
    }
}

if (!function_exists('patcherly_demo_render')) {
    function patcherly_demo_render(): void {
        if (!current_user_can(patcherly_admin_capability())) { return; }
        // __FILE__ is already inside the demo/ folder, so the URL resolves
        // to .../patcherly/demo/demo_data.json (sibling). Previously we
        // passed `dirname(__FILE__) . '/patcherly.php'` as the second arg,
        // which made WP's plugin_basename() treat `patcherly/demo` as the
        // plugin folder and prepend `demo/` to the first arg, producing
        // .../patcherly/demo/demo/demo_data.json (double "demo/") → 404.
        $data_url = plugins_url('demo_data.json', __FILE__);
        $inline_json = '';
        $json_path = __DIR__ . '/demo_data.json';
        if (is_readable($json_path)) {
            $raw_json = file_get_contents($json_path);
            if (is_string($raw_json)) {
                $decoded_inline = json_decode($raw_json, true);
                if (is_array($decoded_inline)) {
                    $decoded_inline = patcherly_demo_format_dataset_datetimes($decoded_inline);
                    $inline_json = (string) wp_json_encode($decoded_inline);
                }
            }
        }
        ?>
        <div class="wrap patcherly-wrap patcherly-demo-wrap" data-patcherly-demo data-demo-data-url="<?php echo esc_url($data_url); ?>"<?php echo $inline_json !== '' ? ' data-demo-data-json="' . esc_attr($inline_json) . '"' : ''; ?>>
            <?php if ($inline_json !== '') : ?>
                <script type="application/json" id="patcherly-demo-data-inline"><?php echo $inline_json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_json_encode() output ?></script>
            <?php endif; ?>
            <div class="patcherly-page-head">
                <div>
                    <h1><?php esc_html_e('Demo (explore)', 'patcherly'); ?></h1>
                    <p class="patcherly-page-head__sub"><?php esc_html_e('The Errors page with sample data. Click a row, try the buttons, follow the tour.', 'patcherly'); ?></p>
                </div>
                <button type="button" class="patcherly-btn patcherly-btn--ghost" id="patcherly-demo-tour">
                    <span class="dashicons dashicons-controls-repeat" aria-hidden="true"></span><span><?php esc_html_e('Restart tour', 'patcherly'); ?></span>
                </button>
                <button type="button" class="patcherly-btn patcherly-btn--ghost" id="patcherly-demo-reset"><?php esc_html_e('Reset demo', 'patcherly'); ?></button>
            </div>

            <div class="patcherly-demo-banner" role="note">
                <span class="dashicons dashicons-welcome-learn-more" aria-hidden="true"></span>
                <p>
                    <strong><?php esc_html_e('Demo mode.', 'patcherly'); ?></strong>
                    <?php esc_html_e('Everything here is sample data that stays in this browser tab: nothing is sent to Patcherly and no file changes. Try the buttons, then connect your site from Overview.', 'patcherly'); ?>
                </p>
            </div>

            <?php Patcherly_Connector_Plugin::render_errors_list_card('patcherly-demo'); ?>

            <div id="patcherly-demo-tour-overlay" class="patcherly-demo-tour" hidden>
                <div class="patcherly-demo-tour__backdrop"></div>
                <div class="patcherly-demo-tour__bubble" role="dialog" aria-modal="true" aria-labelledby="patcherly-demo-tour-title">
                    <span class="patcherly-demo-tour__step" hidden></span>
                    <h3 id="patcherly-demo-tour-title" class="patcherly-demo-tour__title"></h3>
                    <p class="patcherly-demo-tour__body"></p>
                    <div class="patcherly-demo-tour__cta" hidden></div>
                    <div class="patcherly-demo-tour__nav">
                        <button type="button" class="patcherly-btn patcherly-btn--sm patcherly-demo-tour__skip" data-tour-act="skip"><?php esc_html_e('Skip tour', 'patcherly'); ?></button>
                        <span class="patcherly-list-toolbar__spacer"></span>
                        <button type="button" class="patcherly-btn patcherly-btn--sm patcherly-demo-tour__back" data-tour-act="back"><?php esc_html_e('Back', 'patcherly'); ?></button>
                        <button type="button" class="patcherly-btn patcherly-btn--sm patcherly-btn--primary" data-tour-act="next"><?php esc_html_e('Next', 'patcherly'); ?></button>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }
}

if (!function_exists('patcherly_demo_enqueue_assets')) {
    /**
     * Enqueue demo-only CSS + JS for ?page=patcherly-demo. Asset URLs computed off the
     * plugin file so they survive symlinks.
     *
     * @param string $base    Base plugin URL.
     * @param string $version Plugin version string for cache-busting.
     */
    function patcherly_demo_enqueue_assets(string $base, string $version): void {
        // Per-file mtime → bumps the asset URL on in-place edits; falls back to plugin version.
        $ver = function (string $rel) use ($version): string {
            if (class_exists('Patcherly_Connector_Plugin') && method_exists('Patcherly_Connector_Plugin', 'asset_version')) {
                return Patcherly_Connector_Plugin::asset_version($rel);
            }
            return $version;
        };
        wp_enqueue_style(
            'patcherly-demo',
            $base . 'demo/assets/css/patcherly-demo.css',
            ['patcherly'],
            $ver('demo/assets/css/patcherly-demo.css')
        );
        // Shared PatcherlyFormat helper - same status labels/badges as the real Errors page.
        wp_enqueue_script(
            'patcherly-format',
            $base . 'assets/js/patcherly-format.js',
            [],
            $ver('assets/js/patcherly-format.js'),
            true
        );
        wp_localize_script('patcherly-format', 'PATCHERLY_FORMAT', Patcherly_Connector_Plugin::build_format_i18n());
        // Same list UI module as the real Errors page (rows, panel, dialogs, toasts).
        wp_enqueue_script(
            'patcherly-errors-ui',
            $base . 'assets/js/patcherly-errors-ui.js',
            ['patcherly-format'],
            $ver('assets/js/patcherly-errors-ui.js'),
            true
        );
        wp_enqueue_script(
            'patcherly-demo',
            $base . 'demo/assets/js/patcherly-demo.js',
            ['patcherly-errors-ui'],
            $ver('demo/assets/js/patcherly-demo.js'),
            true
        );
        $server_url = (string) get_option('patcherly_server_url', '');
        $dashboard_url = class_exists('Patcherly_Connector_Plugin')
            ? Patcherly_Connector_Plugin::derive_dashboard_url($server_url)
            : 'https://app.patcherly.com';
        wp_localize_script('patcherly-demo', 'PATCHERLY_DEMO', [
            'dashboardUrl' => $dashboard_url,
            'homeUrl'      => admin_url('admin.php?page=patcherly'),
            'errorsUrl'    => admin_url('admin.php?page=patcherly-connector-errors'),
            'settingsUrl'  => admin_url('admin.php?page=patcherly-settings'),
        ]);
        wp_localize_script('patcherly-demo', 'PATCHERLY_DEMO_I18N', [
            'noResults'         => __('No errors match these filters.', 'patcherly'),
            'reset'             => __('Demo state reset.', 'patcherly'),
            'tour_done'         => __('Tour finished - explore as you like.', 'patcherly'),
            /* translators: 1: current step number, 2: number of steps */
            'tour_step'         => __('Step %1$s of %2$s', 'patcherly'),
            // Toast messages used by patcherly-demo.js performAction().
            'toast_analyzing'    => __('AI analysis started (mock).', 'patcherly'),
            'toast_analyzed'     => __('Analysis finished (mock).', 'patcherly'),
            'toast_applying'     => __('Applying the AI-drafted fix (mock).', 'patcherly'),
            'toast_fix_applied'  => __('AI-drafted fix applied (mock).', 'patcherly'),
            'toast_reject_patch' => __('Patch rejected (mock).', 'patcherly'),
            'toast_bad_patch'    => __('Marked as bad patch (mock).', 'patcherly'),
            'toast_mark_fixed'   => __('Marked as manually patched (mock).', 'patcherly'),
            'toast_rolling_back' => __('Restoring the backup (mock).', 'patcherly'),
            'toast_rolled_back'  => __('Restored from backup (mock).', 'patcherly'),
            'toast_restored'     => __('Error restored to pending (mock).', 'patcherly'),
            'toast_ignored'      => __('Hidden from the main list (mock).', 'patcherly'),
            'toast_deleted'      => __('Deleted (mock).', 'patcherly'),
            'preview_ai_comment_body' => __('In the real product, the AI explains the root cause and how the patch resolves it here.', 'patcherly'),
            'tour_outro_go_dashboard' => __('Go to dashboard', 'patcherly'),
            /* translators: 1: link to Home for pairing, 2: link to the Errors page, 4: link to Settings to hide the Demo submenu */
            'tour_outro_body' => __('Mock data only. After you connect from %1$s, live errors appear in %2$s. Hide Demo from %4$s when finished.', 'patcherly'),
            'tour_link_wp_errors'     => __('Patcherly → Errors', 'patcherly'),
            'tour_link_dashboard'     => __('dashboard', 'patcherly'),
            'tour_link_home'          => __('Home', 'patcherly'),
            'tour_link_settings'      => __('Settings', 'patcherly'),
        ]);
        if (!function_exists('patcherly_site_datetime_js_config')) {
            require_once dirname(__DIR__) . '/includes/boot/datetime_helpers.php';
        }
        wp_localize_script('patcherly-demo', 'PATCHERLY_DEMO_DT', patcherly_site_datetime_js_config());
    }
}
