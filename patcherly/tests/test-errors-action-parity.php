<?php
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.WP.AlternativeFunctions,WordPress.NamingConventions.PrefixAllGlobals -- dev-only static contract test.
/**
 * test-errors-action-parity.php
 *
 * v1.49.5 - pins the Errors page dashboard-parity action set. The user
 * promise (in help/connectors/wordpress.md and docs/connectors/
 * wordpress-plugin.md) is that the WP Errors page exposes the same
 * lifecycle actions as the React dashboard. This test enforces that
 * promise: every action the dashboard offers must have a matching PHP
 * AJAX proxy AND a matching `data-act` button in the row-actions JS.
 *
 * Asserted invariants:
 *   1. Dashboard-parity `ajax_error_*` proxies all exist on the plugin class.
 *   2. Each is registered via `add_action('wp_ajax_patcherly_error_*')`.
 *   3. Each goes through the shared `proxy_error_action()` helper so
 *      the authn / signing / structured-error paths are uniform.
 *   4. `assets/js/patcherly-errors-ui.js` (row next step + error panel, shared
 *      with the Demo page) emits the tenant lifecycle verbs and
 *      `assets/js/patcherly-errors.js` handles each of them.
 *   5. The shared format helper is enqueued by both pages.
 */

function parity_fail($msg) { fwrite(STDERR, "FAIL: {$msg}\n"); exit(1); }

$plugin = __DIR__ . '/../patcherly.php';
$errJs  = __DIR__ . '/../assets/js/patcherly-errors.js';
$fmtJs  = __DIR__ . '/../assets/js/patcherly-format.js';
$uiJs   = __DIR__ . '/../assets/js/patcherly-errors-ui.js';
$cssFile = __DIR__ . '/../assets/css/patcherly-connector.css';
foreach ([$plugin, $errJs, $fmtJs, $uiJs, $cssFile] as $f) {
    if (!is_file($f)) { parity_fail("Missing file: {$f}"); }
}
$pluginSrc = file_get_contents($plugin);
/** JS source with `__('text', 'patcherly')` reduced to 'text', so the checks below read the copy itself. */
function js_source_without_i18n(string $path): string {
    return (string) preg_replace("/\\b__\\(((['\"])(?:(?!\\2)[^\\\\]|\\\\.)*\\2), 'patcherly'\\)/", '$1', (string) file_get_contents($path));
}

$errSrc    = js_source_without_i18n($errJs);
$fmtSrc    = js_source_without_i18n($fmtJs);
$uiSrc     = js_source_without_i18n($uiJs);
$cssSrc    = file_get_contents($cssFile);

$proxies = ['ajax_error_analyze', 'ajax_error_preview_fix', 'ajax_error_apply_fix', 'ajax_error_rollback', 'ajax_error_restore', 'ajax_error_ignore', 'ajax_error_mark_fixed', 'ajax_error_reject_patch'];
foreach ($proxies as $fn) {
    if (!preg_match('#public\s+function\s+' . preg_quote($fn, '#') . '\(\)#', $pluginSrc)) {
        parity_fail("patcherly.php is missing dashboard-parity proxy: {$fn}()");
    }
}

$actions = ['patcherly_error_analyze', 'patcherly_error_preview_fix', 'patcherly_error_apply_fix', 'patcherly_error_rollback', 'patcherly_error_restore', 'patcherly_error_ignore', 'patcherly_error_mark_fixed', 'patcherly_error_reject_patch', 'patcherly_error_retry_analysis', 'patcherly_error_retry_apply'];
foreach ($actions as $action) {
    $needle = "add_action('wp_ajax_{$action}'";
    if (strpos($pluginSrc, $needle) === false) {
        parity_fail("Missing add_action registration for {$action}");
    }
}

if (!preg_match('#private\s+function\s+proxy_error_action#', $pluginSrc)) {
    parity_fail('proxy_error_action() shared helper is missing.');
}

$verbs = ['analyze', 'retry_analysis', 'preview_fix', 'approve_fix', 'rollback', 'restore', 'reject_patch', 'ignore', 'delete', 'mark_fixed', 'retry_apply'];
foreach ($verbs as $verb) {
    if (strpos($uiSrc, "act('" . $verb . "'") === false && strpos($uiSrc, "act: '" . $verb . "'") === false) {
        parity_fail("patcherly-errors-ui.js does not emit the canonical action verb: {$verb}");
    }
    if (strpos($errSrc, "'" . $verb . "'") === false && strpos($errSrc, $verb . ':') === false) {
        parity_fail("patcherly-errors.js does not handle the action verb: {$verb}");
    }
}
if (strpos($uiSrc, "'Analyze with AI'") === false) {
    parity_fail('patcherly-errors-ui.js must surface Analyze with AI on pending errors.');
}
if (strpos($fmtSrc, "label: 'Analyze with AI'") === false) {
    parity_fail('patcherly-format.js ACTION_LEGEND_GROUPS must label the analyze action Analyze with AI.');
}
if (strpos($fmtSrc, 'Approve for Analysis') !== false || strpos($fmtSrc, 'Queue this error for AI analysis') !== false) {
    parity_fail('patcherly-format.js must not use legacy Approve for Analysis legend copy.');
}

if (strpos($uiSrc, 'data-act') === false || strpos($errSrc, "getAttribute('data-act')") === false) {
    parity_fail('Row and panel actions must dispatch through data-act attributes.');
}
if (strpos($errSrc, 'renderLoadingRows') === false || strpos($errSrc, 'tableSkeletonRowsHtml') === false) {
    parity_fail('patcherly-errors.js must show skeleton rows while fetching errors (renderLoadingRows + tableSkeletonRowsHtml).');
}
if (strpos($fmtSrc, 'tableSkeletonRowsHtml') === false) {
    parity_fail('patcherly-format.js must export tableSkeletonRowsHtml for shared loading rows.');
}
if (strpos($errSrc, 'setBusy(btn, true)') === false) {
    parity_fail('patcherly-errors.js must mark action buttons busy while requests run (setBusy).');
}
if (strpos($uiSrc, 'canRollbackFix') === false) {
    parity_fail('patcherly-errors-ui.js must gate rollback on canRollbackFix (backup_path required).');
}
if (strpos($errSrc, 'UI.chooseRejectResolution()') === false || strpos($errSrc, 'UI.chooseMarkFixedResolution()') === false) {
    parity_fail('patcherly-errors.js must ask for the reject / mark-fixed resolution before calling the API.');
}
// The API refuses a rollback without `rollback_reason`.
if (strpos($errSrc, 'rollback_reason: rollback.choice') === false || strpos($pluginSrc, "wp_json_encode(['rollback_reason' => \$reason, 'rollback_comment'") === false) {
    parity_fail('Rollback in wp-admin must send rollback_reason.');
}
if (substr_count($errSrc, '.comment }') !== 3 || substr_count($pluginSrc, '=> $this->posted_comment()]') !== 3) {
    parity_fail('Reject, mark-fixed and rollback in wp-admin must send the optional comment.');
}
foreach (['patch_didnt_fix', 'patch_caused_issues', 'user_decision', 'other'] as $reason) {
    if (strpos($uiSrc, 'data-resolution="' . $reason . '"') === false) {
        parity_fail("Rollback dialog is missing the reason {$reason}.");
    }
}
// Dashboard parity (renderDetailActions): Retry Patch → Apply patch → Reject patch → Mark as manually patched.
$retryApplyPos = strpos($uiSrc, "act('retry_apply'");
$approvePos = strpos($uiSrc, "act('approve_fix'");
$rejectPos = strpos($uiSrc, "act('reject_patch'");
$markPos = strpos($uiSrc, "act('mark_fixed'");
if ($approvePos === false || $rejectPos === false || $retryApplyPos === false || $markPos === false) {
    parity_fail('patcherly-errors-ui.js panelActions() must emit retry_apply, approve_fix, reject_patch and mark_fixed.');
}
$panelStart = strpos($uiSrc, 'function panelActions(');
if ($panelStart === false) {
    parity_fail('patcherly-errors-ui.js panelActions() is missing.');
}
$panelBody = substr($uiSrc, $panelStart, 2500);
$order = [strpos($panelBody, "act('retry_apply'"), strpos($panelBody, "act('approve_fix'"), strpos($panelBody, "act('reject_patch'"), strpos($panelBody, "act('mark_fixed'")];
$sorted = $order;
sort($sorted);
if (in_array(false, $order, true) || $order !== $sorted) {
    parity_fail('panelActions() must order Retry Patch, Apply patch, Reject patch, Mark as manually patched (dashboard renderDetailActions).');
}
if (strpos($cssSrc, '.patcherly-row-actions__inner') === false || strpos($cssSrc, '.patcherly-panel__foot') === false) {
    parity_fail('patcherly-connector.css must style the row action cell and the error panel footer.');
}
if (strpos($fmtSrc, 'blocked by site security. Apply from WordPress.') === false) {
    parity_fail('patcherly-format.js retryApplyActionTitle must use short Cloudflare copy for WP.');
}
if (strpos($fmtSrc, 'Patcherly → Errors') !== false) {
    parity_fail('patcherly-format.js must not use long dashboard menu-path copy in WP format helpers.');
}
if (strpos($pluginSrc, '/reject-patch') === false) {
    parity_fail('ajax_error_reject_patch must proxy POST /reject-patch with a resolution body.');
}
if (strpos($pluginSrc, '/mark-fixed') === false || strpos($pluginSrc, 'manual_suggestion') === false) {
    parity_fail('ajax_error_mark_fixed must proxy POST /mark-fixed with a resolution body.');
}
if (strpos($pluginSrc, '?preview=1') === false) {
    parity_fail('ajax_error_preview_fix must call GET /fix?preview=1 for operator preview.');
}

if (strpos($fmtSrc, 'IGNORE_USER_ALLOWED_STATUSES') === false) {
    parity_fail('patcherly-format.js must gate Hide via IGNORE_USER_ALLOWED_STATUSES allow-list.');
}
if (strpos($fmtSrc, 'IGNORE_ACTION_HIDDEN_STATUSES') !== false) {
    parity_fail('patcherly-format.js must not use legacy IGNORE_ACTION_HIDDEN_STATUSES deny-list.');
}
if (strpos($errSrc, "act === 'ignore'") === false || strpos($errSrc, "'Hide Error & Ignore failed.'") === false) {
    parity_fail('patcherly-errors.js must surface Hide failures via showToast.');
}

echo "wp test-errors-action-parity.php: OK\n";
