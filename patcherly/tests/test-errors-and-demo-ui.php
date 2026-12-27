<?php
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.WP.AlternativeFunctions,WordPress.NamingConventions.PrefixAllGlobals -- dev-only static contract test.
/**
 * test-errors-and-demo-ui.php
 *
 * Pins the user-visible behaviour of the Errors page (`patcherly.php`
 * `render_errors_page()`) and the Demo page (`demo/demo.php`) so a
 * future refactor cannot silently revert any of the five ergonomic
 * contracts the two surfaces share.
 *
 * Asserted invariants:
 *
 *   0. patcherly-connector.css parses (balanced braces).
 *   1. Status badges expose hover tooltips (STATUS_TOOLTIPS, title=).
 *   2. Action icons and legends: PatcherlyFormat icons, iconButtonHtml(),
 *      the Legend drawer and its v2 action groups, status legend parity.
 *   3. One list card for both pages (render_errors_list_card): status
 *      tabs, filters, columns (dashboard v2 defaults), Legend + pager.
 *   4. One JS module for rows, the error panel, dialogs and toasts
 *      (patcherly-errors-ui.js) gated by the PatcherlyFormat rules.
 *   5. Demo tour targets the shared card and clamps to the viewport.
 *   6. Detected / Last seen timestamps use the site timezone.
 *   7. Delete outcomes show a toast.
 *
 * Usage:  php connectors/patcherly/tests/test-errors-and-demo-ui.php
 */

function errors_demo_ui_fail($msg) { fwrite(STDERR, "FAIL: {$msg}\n"); exit(1); }

$plugin  = __DIR__ . '/../patcherly.php';
$errJs   = __DIR__ . '/../assets/js/patcherly-errors.js';
$fmtJs   = __DIR__ . '/../assets/js/patcherly-format.js';
$css     = __DIR__ . '/../assets/css/patcherly-connector.css';
$demoPhp = __DIR__ . '/../demo/demo.php';
$demoJs  = __DIR__ . '/../demo/assets/js/patcherly-demo.js';
$demoCss = __DIR__ . '/../demo/assets/css/patcherly-demo.css';
$uiJs    = __DIR__ . '/../assets/js/patcherly-errors-ui.js';
foreach ([$plugin, $errJs, $fmtJs, $css, $demoPhp, $demoJs, $demoCss, $uiJs] as $f) {
    if (!is_file($f)) { errors_demo_ui_fail("Missing file: {$f}"); }
}
$pluginSrc  = file_get_contents($plugin);
/** JS source with `__('text', 'patcherly')` reduced to 'text', so the checks below read the copy itself. */
function js_source_without_i18n(string $path): string {
    return (string) preg_replace("/\\b__\\(((['\"])(?:(?!\\2)[^\\\\]|\\\\.)*\\2), 'patcherly'\\)/", '$1', (string) file_get_contents($path));
}

$errSrc     = js_source_without_i18n($errJs);
$fmtSrc     = js_source_without_i18n($fmtJs);
$uiSrc      = js_source_without_i18n($uiJs);
$cssSrc     = file_get_contents($css);

/* ── 0. Connector CSS must parse (balanced braces) ─────────────────── */
$cssNoComments = preg_replace('#/\*.*?\*/#s', '', $cssSrc);
if (!is_string($cssNoComments)) {
    errors_demo_ui_fail('patcherly-connector.css brace check failed (could not strip comments).');
}
$openBraces  = substr_count($cssNoComments, '{');
$closeBraces = substr_count($cssNoComments, '}');
if ($openBraces !== $closeBraces) {
    errors_demo_ui_fail("patcherly-connector.css has unbalanced braces ({$openBraces} open, {$closeBraces} close) - stylesheet will fail to load in the browser.");
}
if (preg_match('/\.patcherly-columns-toggle\s*\{\s*\.patcherly-columns-menu\s*\{/', $cssNoComments)) {
    errors_demo_ui_fail('patcherly-connector.css has a nested .patcherly-columns-menu inside .patcherly-columns-toggle - invalid CSS from a duplicate selector block.');
}
if (strpos($cssSrc, '.patcherly-info-tip') === false || strpos($cssSrc, '.patcherly-card-label-row') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style Home usage/metric label info tips (.patcherly-card-label-row, .patcherly-info-tip).');
}

$demoPhpSrc = file_get_contents($demoPhp);
$demoJsSrc  = js_source_without_i18n($demoJs);

/* ── 1. Status badge tooltips ───────────────────────────────────────── */
if (strpos($fmtSrc, 'STATUS_TOOLTIPS') === false) {
    errors_demo_ui_fail('patcherly-format.js must expose a STATUS_TOOLTIPS map (one short hover explanation per canonical status).');
}
if (strpos($fmtSrc, 'formatStatusTooltip') === false) {
    errors_demo_ui_fail('patcherly-format.js must export formatStatusTooltip() so callers can render their own tooltips for ad-hoc labels.');
}
if (!preg_match('/title="\'\s*\+\s*escHtml\(tip\)/', $fmtSrc) && strpos($fmtSrc, 'title="') === false) {
    errors_demo_ui_fail('statusBadgeHtml() must embed the tooltip via a `title="…"` attribute.');
}
// Every canonical status needs a non-empty tooltip - otherwise the
// operator sees an empty hover and wonders what we mean.
$canonicalStatuses = [
    'pending', 'pending_analysis', 'analysis_failed', 'analyzed',
    'awaiting_approval', 'manual_review_required', 'approved', 'applying',
    'fixed', 'failed', 'rolling_back', 'rolled_back',
    'rollback_failed', 'dismissed', 'ignored', 'excluded', 'manual',
];
// Scope the search to the STATUS_TOOLTIPS map body so the STATUS_LABELS
// short labels at the top of the file can't satisfy this check by
// accident - and accept either single- or double-quoted tooltip strings
// (some tooltips contain apostrophes and have to escape via "…").
$tooltipsPos = strpos($fmtSrc, 'STATUS_TOOLTIPS');
if ($tooltipsPos === false) {
    errors_demo_ui_fail("STATUS_TOOLTIPS map body is unreachable for the per-status sanity check.");
}
$tooltipsEnd = strpos($fmtSrc, '};', $tooltipsPos);
$tooltipsBlock = substr($fmtSrc, $tooltipsPos, ($tooltipsEnd === false ? 4000 : $tooltipsEnd - $tooltipsPos));
foreach ($canonicalStatuses as $s) {
    // The tooltip definition appears as `<status>:` followed by a
    // single- or double-quoted string longer than 10 characters.
    // Anything shorter is almost certainly the bare label, not an
    // explanation.
    if (!preg_match("#" . preg_quote($s, '#') . "\s*:\s*(['\"])(?:(?!\\1)[^\\\\]|\\\\.){10,}\\1#", $tooltipsBlock)) {
        errors_demo_ui_fail("STATUS_TOOLTIPS is missing a sentence-length tooltip for canonical status: {$s}");
    }
}

/* ── 2. Action icons mirror the dashboard ──────────────────────────── */
if (strpos($fmtSrc, 'iconButtonHtml') === false) {
    errors_demo_ui_fail('patcherly-format.js must export iconButtonHtml() so both pages render identical row-action buttons.');
}
foreach (['eye', 'brain', 'check', 'x', 'rotateCcw', 'refreshCw', 'clock', 'trash', 'loader'] as $iconKey) {
    if (!preg_match("#" . preg_quote($iconKey, '#') . "\s*:\s*'<#", $fmtSrc)) {
        errors_demo_ui_fail("patcherly-format.js ICON_PATHS is missing the {$iconKey} SVG path.");
    }
}
if (strpos($fmtSrc, "shield:") === false || strpos($fmtSrc, 'shieldCheck:') === false) {
    errors_demo_ui_fail('patcherly-format.js ICON_PATHS must include shield and shieldCheck for apply actions.');
}
if (strpos($demoJsSrc, 'buildOutroTourBodyHtml') === false || strpos($demoJsSrc, 'patcherly-demo-tour__cta-btn') === false) {
    errors_demo_ui_fail('patcherly-demo.js outro tour step must link dashboard URLs and render a Go To Dashboard CTA.');
}
if (strpos($demoPhpSrc, 'PATCHERLY_DEMO') === false || strpos($demoPhpSrc, 'derive_dashboard_url') === false) {
    errors_demo_ui_fail('demo.php must localize PATCHERLY_DEMO with derive_dashboard_url() for tour deep-links.');
}
if (strpos($fmtSrc, "awaiting_approval:       'Awaiting approval'") !== false) {
    errors_demo_ui_fail("patcherly-format.js must not use retired label 'Awaiting approval' for awaiting_approval.");
}
if (strpos($fmtSrc, "Awaiting PR merge") === false) {
    errors_demo_ui_fail("patcherly-format.js must label applying+github_pr as 'Awaiting PR merge' (dashboard parity).");
}
if (strpos($fmtSrc, "awaiting_pr_merge") === false) {
    errors_demo_ui_fail("patcherly-format.js Apply legend must include awaiting_pr_merge (dashboard parity).");
}
if (strpos($fmtSrc, "apply_dispatch_channel") === false || strpos($fmtSrc, "github_pr") === false) {
    errors_demo_ui_fail("patcherly-format.js must branch formatApproveDispatchFeedback on github_pr channel.");
}
if (strpos($fmtSrc, "formatRetryDispatchFeedback") === false
    || strpos($fmtSrc, "GitHub pull request updated") === false) {
    errors_demo_ui_fail("patcherly-format.js must provide formatRetryDispatchFeedback for github_pr channel.");
}
$errorsJsSrc = file_get_contents(__DIR__ . '/../assets/js/patcherly-errors.js');
if ($errorsJsSrc === false || strpos($errorsJsSrc, "formatRetryDispatchFeedback") === false) {
    errors_demo_ui_fail("patcherly-errors.js retry success toast must use formatRetryDispatchFeedback.");
}
if (strpos($uiSrc, "isAwaitingPrMerge") === false) {
    errors_demo_ui_fail("patcherly-errors-ui.js applying state must use isAwaitingPrMerge for Awaiting PR merge.");
}
if (strpos($fmtSrc, "dismissed:               'Dismissed (legacy)'") !== false) {
    errors_demo_ui_fail("patcherly-format.js must not suffix dismissed with (legacy).");
}
if (strpos($fmtSrc, "dismissed:               'Dismissed'") === false) {
    errors_demo_ui_fail("patcherly-format.js must label dismissed as 'Dismissed' (dashboard parity).");
}
if (strpos($fmtSrc, 'Legacy status from older Patcherly') !== false
    || strpos($fmtSrc, 'Legacy - mark-fixed') !== false) {
    errors_demo_ui_fail('patcherly-format.js must not use Legacy wording in status tooltips or legend blurbs.');
}
if (strpos($fmtSrc, "dismissed:               'Read-only status - use Hide or Reject patch on new errors.'") === false) {
    errors_demo_ui_fail('patcherly-format.js dismissed tooltip must match dashboard read-only copy.');
}
if (strpos($pluginSrc, "'Dismissed (legacy)'") !== false || strpos($demoPhpSrc, "'Dismissed (legacy)'") !== false) {
    errors_demo_ui_fail('Errors/Demo status filter options must not use Dismissed (legacy).');
}
// Legacy dismissed/manual stay on badge maps but are omitted from default filter selects.
$auditFmtSrc = file_get_contents(__DIR__ . '/../assets/js/patcherly-audit-format.js');
if ($auditFmtSrc === false || strpos($auditFmtSrc, "view=history") === false) {
    errors_demo_ui_fail('patcherly-audit-format.js must deep-link error audit rows to /errors?error=…&view=history.');
}
if (strpos($pluginSrc, "'dashboardUrl'") === false || strpos($pluginSrc, 'PATCHERLY_ERRORS') === false) {
    // dashboardUrl is also localized for Home/Settings; Errors page must include it for history links.
    if (!preg_match("/wp_localize_script\\(\\s*'patcherly-errors'[\\s\\S]{0,900}'dashboardUrl'/", $pluginSrc)) {
        errors_demo_ui_fail("PATCHERLY_ERRORS localize must include dashboardUrl for history deep-links.");
    }
}
if (strpos($fmtSrc, "awaiting_approval:       'ok'") === false) {
    errors_demo_ui_fail("patcherly-format.js must use ok (green) badge tone for awaiting_approval (Ready to Patch - dashboard parity).");
}
if (strpos($fmtSrc, "manual_review_required:  'ai'") === false) {
    errors_demo_ui_fail("patcherly-format.js must use ai badge tone for manual_review_required (dashboard parity).");
}
if (strpos($fmtSrc, "flag: 'insufficient_context'") === false && strpos($fmtSrc, 'flag: "insufficient_context"') === false) {
    errors_demo_ui_fail("patcherly-format.js STATUS_LEGEND must include the Insufficient context flag badge entry.");
}
if (strpos($fmtSrc, "flag: 'not_patchable'") === false && strpos($fmtSrc, 'flag: "not_patchable"') === false) {
    errors_demo_ui_fail("patcherly-format.js STATUS_LEGEND must include the Not patchable flag badge entry.");
}
if (strpos($fmtSrc, 'isInsufficientContextError') === false || strpos($fmtSrc, 'hasConcludedNoDraftDisposition') === false) {
    errors_demo_ui_fail("patcherly-format.js must export isInsufficientContextError / hasConcludedNoDraftDisposition (dashboard parity).");
}
if (strpos($fmtSrc, "flag: 'bad_patch'") === false && strpos($fmtSrc, 'flag: "bad_patch"') === false) {
    errors_demo_ui_fail("patcherly-format.js STATUS_LEGEND must include the Bad patch flag badge entry.");
}
if (strpos($fmtSrc, "flag: 'source_changed'") === false && strpos($fmtSrc, 'flag: "source_changed"') === false) {
    errors_demo_ui_fail("patcherly-format.js STATUS_LEGEND must include the Source changed flag badge entry.");
}
if (strpos($fmtSrc, "flag: 'stale_patch'") === false && strpos($fmtSrc, 'flag: "stale_patch"') === false) {
    errors_demo_ui_fail("patcherly-format.js STATUS_LEGEND must include the Stale patch flag badge entry.");
}
if (strpos($fmtSrc, 'isSourceChangedError') === false || strpos($fmtSrc, 'sourceChangedBadgeHtml') === false) {
    errors_demo_ui_fail("patcherly-format.js must export isSourceChangedError / sourceChangedBadgeHtml (dashboard parity).");
}
if (strpos($fmtSrc, 'isStalePatchError') === false) {
    errors_demo_ui_fail("patcherly-format.js must export isStalePatchError (dashboard parity).");
}
if (strpos($fmtSrc, "flag: 'suspicious'") === false && strpos($fmtSrc, 'flag: "suspicious"') === false) {
    errors_demo_ui_fail("patcherly-format.js STATUS_LEGEND must include the Suspicious flag badge entry.");
}
if (strpos($fmtSrc, "awaiting_approval:       'Ready to Patch'") === false) {
    errors_demo_ui_fail("patcherly-format.js must label awaiting_approval as 'Ready to Patch' to match the dashboard status badge.");
}
foreach (['.patcherly-icon-btn', '.patcherly-icon-btn--info', '.patcherly-icon-btn--accent', '.patcherly-icon-btn--success', '.patcherly-icon-btn--warning', '.patcherly-icon-btn--danger', '.patcherly-icon-btn--muted', '.patcherly-icon-btn--loading'] as $sel) {
    if (strpos($cssSrc, $sel) === false) {
        errors_demo_ui_fail("patcherly-connector.css is missing the action-icon CSS selector: {$sel}");
    }
}

if (strpos($fmtSrc, 'actionsLegendHtml') === false || strpos($fmtSrc, 'statusLegendHtml') === false || strpos($fmtSrc, 'bindLegendButton') === false) {
    errors_demo_ui_fail('patcherly-format.js must build the action / status legends and export bindLegendButton() for the toolbar Legend drawer.');
}
if (strpos($cssSrc, '.patcherly-legend-drawer') === false || strpos($cssSrc, '.patcherly-legend-rows') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style the Legend drawer and its rows.');
}
if (strpos($pluginSrc, 'patcherly-legend-mount') !== false || strpos($demoPhpSrc, 'patcherly-legend-mount') !== false) {
    errors_demo_ui_fail('Legends live in the Legend drawer, not in page footer mounts.');
}
if (strpos($cssSrc, '.patcherly-status-badge--loading') === false && strpos($cssSrc, '.patcherly-status-badge--waiting') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style waiting/applying status badges (.patcherly-status-badge--waiting or compat --loading).');
}
if (strpos($fmtSrc, "approved_waiting") === false) {
    errors_demo_ui_fail('patcherly-format.js STATUS_LEGEND must include approved_waiting sub-phase for Waiting for connector badge parity.');
}
if (strpos($fmtSrc, "status === 'pending_analysis') return 'pulse'") === false
    && strpos($fmtSrc, 'status === "pending_analysis") return "pulse"') === false) {
    errors_demo_ui_fail('patcherly-format.js statusWaitingMotion must pulse pending_analysis (parity with dashboard errorStatus.ts).');
}
if (strpos($fmtSrc, 'In the queue for AI analysis.') === false) {
    errors_demo_ui_fail('patcherly-format.js STATUS_LEGEND pending_analysis blurb must describe waiting for AI analysis.');
}
if (strpos($fmtSrc, 'legendHelpFooter') === false || strpos($fmtSrc, 'Approving patches in Help') === false) {
    errors_demo_ui_fail('patcherly-format.js legends must include Help footer links (approving patches / error statuses).');
}
if (strpos($cssSrc, '.patcherly-legend-help') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style .patcherly-legend-help footer links.');
}
if (strpos($fmtSrc, 'waitingIconTintClass') === false || strpos($fmtSrc, 'patcherly-icon-btn--waiting-success') === false) {
    errors_demo_ui_fail('patcherly-format.js busy/waiting icons must use stage-tint waiting classes (not rainbow loading).');
}
if (strpos($cssSrc, 'rainbow gradient') !== false) {
    errors_demo_ui_fail('patcherly-connector.css must not document rainbow gradient loading for waiting icons.');
}
if (strpos($cssSrc, '.patcherly-icon-btn--waiting-ai') === false || strpos($cssSrc, '.patcherly-icon-btn--waiting-warning') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style AI and warning waiting icon tints.');
}
if (strpos($fmtSrc, 'canShowIgnoreAction') === false) {
    errors_demo_ui_fail('patcherly-format.js must export canShowIgnoreAction() for row-action parity with the dashboard.');
}
if (strpos($fmtSrc, 'IGNORE_USER_ALLOWED_STATUSES') === false) {
    errors_demo_ui_fail('patcherly-format.js must gate Hide via IGNORE_USER_ALLOWED_STATUSES allow-list.');
}
if (strpos($fmtSrc, 'canShowRejectPatchAction') === false) {
    errors_demo_ui_fail('patcherly-format.js must export canShowRejectPatchAction() for post-analysis reject parity.');
}
if (strpos($cssSrc, 'patcherly-errors-row--excluded') === false || strpos($cssSrc, 'td:not(.patcherly-row-actions)') === false) {
    errors_demo_ui_fail('patcherly-connector.css must fade excluded row cells while keeping action icons full strength.');
}
if (strpos($fmtSrc, 'excludedPathRuleLine') === false || strpos($fmtSrc, 'excluded_reason') === false) {
    errors_demo_ui_fail('patcherly-format.js must export excludedPathRuleLine() for path-rule parity with the dashboard history modal.');
}
if (strpos($fmtSrc, 'excluded_reason_display') === false || strpos($fmtSrc, 'causeClassBadgeHtml') === false) {
    errors_demo_ui_fail('patcherly-format.js must prefer excluded_reason_display and export causeClassBadgeHtml for excluded cause tips.');
}

/* ── 3. Shared list card, columns and status tabs ───────────────────── */
// Both pages render the same card (tabs, filters, table, Legend + pager)
// from one PHP method, and the same rows / panel / dialogs from one JS module.
if (strpos($pluginSrc, "self::render_errors_list_card('patcherly-errors')") === false
    || strpos($demoPhpSrc, "Patcherly_Connector_Plugin::render_errors_list_card('patcherly-demo')") === false) {
    errors_demo_ui_fail('Errors and Demo pages must render the shared render_errors_list_card() card.');
}
$cardStart = strpos($pluginSrc, 'public static function render_errors_list_card(');
if ($cardStart === false) {
    errors_demo_ui_fail('patcherly.php must define render_errors_list_card().');
}
$cardSrc = substr($pluginSrc, $cardStart, 9000);
foreach (['-tabs', '-flt-status', '-flt-sev', '-flt-lang', '-flt-clear', '-del-selected', '-columns-toggle', '-columns-menu', '-cb-all', '-tbody', '-legend-open', '-pagination-summary', '-flt-limit', '-page-first', '-page-prev', '-page-status', '-page-next', '-page-last'] as $suffix) {
    if (strpos($cardSrc, '<?php echo $p; ?>' . $suffix . '"') === false) {
        errors_demo_ui_fail("render_errors_list_card() must render the {$suffix} control.");
    }
}
// data-col on every header lets cols.apply() hide cells after each render.
foreach (['message' => 'Error', 'language' => 'Language', 'last_seen' => 'Last seen', 'created' => 'Detected', 'status' => 'Status', 'actions' => 'Action'] as $colId => $label) {
    if (!preg_match('#<th[^>]*data-col="' . $colId . '"[^>]*>\s*<\?php esc_html_e\(\'' . preg_quote($label, '#') . '\', \'patcherly\'\); \?>\s*</th>#', $cardSrc)) {
        errors_demo_ui_fail("render_errors_list_card() header must label data-col=\"{$colId}\" as \"{$label}\".");
    }
}
if (strpos($cardSrc, 'errors_status_filter_options()') === false) {
    errors_demo_ui_fail('The Status filter must list errors_status_filter_options() (one list for both pages).');
}
$optStart = strpos($pluginSrc, 'public static function errors_status_filter_options(');
$optSrc = $optStart === false ? '' : substr($pluginSrc, $optStart, 1600);
if ($optSrc === '' || strpos($optSrc, "'fixed'                  => __('Patched', 'patcherly')") === false
    || strpos($optSrc, "__('Fixed', 'patcherly')") !== false) {
    errors_demo_ui_fail('errors_status_filter_options() must label fixed as Patched (dashboard parity).');
}
if (preg_match("/'(dismissed|manual)'\s*=>/", $optSrc)) {
    errors_demo_ui_fail('errors_status_filter_options() must omit legacy dismissed/manual (API and badge maps keep them).');
}
if (strpos($uiSrc, "COLUMNS_DEFAULT = ['message', 'last_seen', 'status', 'actions']") === false) {
    errors_demo_ui_fail('patcherly-errors-ui.js COLUMNS_DEFAULT must match the dashboard v2 defaults (Language and Detected hidden).');
}
if (strpos($errSrc, "storage: window.localStorage, key: 'patcherly_errors_columns_v3'") === false) {
    errors_demo_ui_fail('patcherly-errors.js must persist column prefs in localStorage (patcherly_errors_columns_v3).');
}
if (strpos($demoJsSrc, "storage: window.sessionStorage, key: 'patcherly_demo_columns_v3'") === false) {
    errors_demo_ui_fail('patcherly-demo.js must persist column prefs in sessionStorage (the demo contract forbids localStorage).');
}
// Status tabs mirror dashboard lib/errors/errorStatus.ts ErrorStatusGroup.
foreach (['needs' => 'Needs action', 'resolved' => 'Resolved', 'ignored' => 'Ignored & excluded', 'all' => 'All'] as $group => $label) {
    if (!preg_match("/'group_{$group}'\\s*=> __\\('" . preg_quote($label, '/') . "', 'patcherly'\\)/", $pluginSrc)) {
        errors_demo_ui_fail("build_errors_ui_i18n() must label the {$group} status tab '{$label}'.");
    }
}
if (strpos($uiSrc, "STATUS_GROUPS = ['needs', 'resolved', 'ignored', 'all']") === false || strpos($uiSrc, "t('group_' + group") === false) {
    errors_demo_ui_fail('patcherly-errors-ui.js status tabs must use the group_* labels from PHP.');
}
if (strpos($uiSrc, 'RESOLVED_STATUSES = { fixed: 1, dismissed: 1, manual: 1 }') === false
    || strpos($uiSrc, 'IGNORED_STATUSES = { ignored: 1, excluded: 1 }') === false) {
    errors_demo_ui_fail('patcherly-errors-ui.js statusGroup() must group statuses like the dashboard (legacy dismissed/manual are Resolved).');
}
if (strpos($errSrc, "fd.set('include_ignored', 'true')") === false || strpos($pluginSrc, "\$params['include_ignored'] = 'true';") === false) {
    errors_demo_ui_fail('The Ignored & excluded and All tabs must pass include_ignored=true through the WP proxy.');
}

/* ── 4. Rows, panel, dialogs (patcherly-errors-ui.js) ───────────────── */
foreach (['UI.rowHtml(', 'UI.createPanel(', 'UI.chooseRejectResolution()', 'UI.chooseMarkFixedResolution()', 'UI.renderTabs(', 'UI.renderPager(', 'UI.bindSelection('] as $call) {
    if (strpos($errSrc, $call) === false || strpos($demoJsSrc, $call) === false) {
        errors_demo_ui_fail("Errors and Demo pages must both use the shared {$call} so the demo cannot drift.");
    }
}
foreach (['canShowIgnoreAction', 'canShowRejectPatchAction', 'canShowApproveFixAction', 'canMarkFixedManually', 'canDeleteError', 'canRetryApply', 'canShowReAnalyzeAction', 'isAwaitingPrMerge', 'analysisRetryOverdueHint', 'causeClassBadgeHtml', 'excludedPathRuleLine', 'errorRowTintClass', 'f.iconButtonHtml('] as $rule) {
    if (strpos($uiSrc, $rule) === false) {
        errors_demo_ui_fail("patcherly-errors-ui.js must gate rows/panel through PatcherlyFormat {$rule} (dashboard parity).");
    }
}
if (strpos($uiSrc, "'view=history'") === false && strpos($uiSrc, '&view=history') === false) {
    errors_demo_ui_fail('The error panel must deep-link Detail & history to /errors?error=…&view=history.');
}
if (strpos($uiSrc, "'Analyze with AI'") === false || strpos($uiSrc, "'Apply patch'") === false || strpos($uiSrc, "'Preview patch'") === false) {
    errors_demo_ui_fail('patcherly-errors-ui.js must use the dashboard v2 labels Analyze with AI, Preview patch, Apply patch.');
}
if (strpos($uiSrc, 'Approve for patching') !== false || strpos($uiSrc, 'Accept fix') !== false) {
    errors_demo_ui_fail('patcherly-errors-ui.js must not surface retired Accept fix / Approve for patching actions.');
}
if (strpos($pluginSrc, 'patcherly-fix-modal') !== false || strpos($errSrc, 'patcherly-error-modal') !== false || strpos($cssSrc, '.patcherly-fix-modal') !== false) {
    errors_demo_ui_fail('The error side panel replaces the preview-fix and full-error modals; their markup and styles must be gone.');
}
if (strpos($cssSrc, '.patcherly-panel__aside') === false || strpos($cssSrc, '.patcherly-dialog') === false || strpos($cssSrc, 'td:not(.patcherly-row-actions)') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style the error panel, the dialogs and the row tints (action cell untinted).');
}
if (strpos($pluginSrc, 'build_format_i18n()') === false || strpos($demoPhpSrc, 'build_format_i18n()') === false
    || strpos($pluginSrc, 'build_errors_ui_i18n') === false) {
    errors_demo_ui_fail('Errors and Demo pages must localize PATCHERLY_FORMAT via build_format_i18n() (legend, disposition and list UI copy).');
}

/* ── 5. Demo tour ───────────────────────────────────────────────────── */
// The overlay click handler must close the tour when the click target
// is not inside the bubble - sniff the bubble.contains(e.target) guard.
if (strpos($demoJsSrc, 'bubble.contains(e.target)') === false) {
    errors_demo_ui_fail('patcherly-demo.js overlay click handler must dismiss the tour when the click is outside the bubble (bubble.contains(e.target) guard).');
}
// Anchored-card viewport clamp.
foreach (['var bw', 'var bh', 'window.innerHeight', 'window.innerWidth', 'rect.bottom', 'rect.top'] as $needle) {
    if (strpos($demoJsSrc, $needle) === false) {
        errors_demo_ui_fail("patcherly-demo.js positionTourBubble() must measure bubble + viewport ({$needle}) to clamp inside boundaries.");
    }
}
foreach (['[data-tour="tabs"]', '[data-tour="status"]', '[data-tour="actions"]', '[data-tour="filters"]'] as $target) {
    if (strpos($demoJsSrc, $target) === false || strpos($cardSrc, substr($target, 1, -1)) === false) {
        errors_demo_ui_fail("Demo tour step {$target} must target an element the shared list card renders.");
    }
}
// Find the Actions tour step body - keep it short.
$actionsStep = '';
if (preg_match("#selector:\s*'\[data-tour=\"actions\"\]'\s*,\s*title:\s*'[^']*'\s*,\s*body:\s*'([^']*)'#", $demoJsSrc, $am)) {
    $actionsStep = $am[1];
} else {
    errors_demo_ui_fail("Couldn't locate the Actions step in patcherly-demo.js TOUR: copy-shortening test can't run.");
}
if (strlen($actionsStep) > 350) {
    errors_demo_ui_fail('Actions tour step body is too long (' . strlen($actionsStep) . " chars). Keep it under 350 chars.");
}
if (strpos($demoJsSrc, 'buildOutroTourBodyHtml') === false || strpos($demoJsSrc, 'patcherly-demo-tour__cta-btn') === false) {
    errors_demo_ui_fail('patcherly-demo.js outro tour step must link dashboard URLs and render a Go To Dashboard CTA.');
}

/* ── 5b. List loading ───────────────────────────────────────────────── */
if (strpos($errSrc, 'payload.items') === false) {
    errors_demo_ui_fail('patcherly-errors.js must parse the paginated errors_list payload shape (items/total/offset/limit).');
}
if (strpos($errSrc, "fd.set('action', 'patcherly_errors_list')") === false || strpos($errSrc, "method: 'POST'") === false) {
    errors_demo_ui_fail('patcherly-errors.js must POST patcherly_errors_list via FormData (GET admin-ajax is blocked on some hosts).');
}
if (strpos($errSrc, "fd.set('offset'") === false) {
    errors_demo_ui_fail('patcherly-errors.js must implement server-side pagination (offset param).');
}

/* ── 6. Detected timestamps use site timezone ───────────────────────── */
$dtHelperSrc = file_get_contents(dirname(__DIR__) . '/includes/boot/datetime_helpers.php');
if ($dtHelperSrc === false) {
    errors_demo_ui_fail('Could not read datetime_helpers.php.');
}
if (strpos($pluginSrc, 'patcherly_site_datetime_js_config') === false) {
    errors_demo_ui_fail('patcherly.php must expose patcherly_site_datetime_js_config() for Errors-page timestamps.');
}
if (strpos($pluginSrc, 'patcherly_site_datetime_js_config()') === false) {
    errors_demo_ui_fail('PATCHERLY_ERRORS must include site timezone from patcherly_site_datetime_js_config().');
}
if (strpos($dtHelperSrc, "'timezone'") === false || strpos($dtHelperSrc, 'wp_date') === false) {
    errors_demo_ui_fail('datetime_helpers.php must format Detected timestamps with wp_date() and site timezone.');
}
if (strpos($fmtSrc, 'formatDateTimeIso') === false) {
    errors_demo_ui_fail('patcherly-format.js must export formatDateTimeIso() for site-timezone date rendering.');
}
if (strpos($fmtSrc, 'applyPhpDateFormat') === false || strpos($fmtSrc, 'date_format') === false) {
    errors_demo_ui_fail('formatDateTimeIso must honour WordPress date_format and time_format options.');
}
if (strpos($fmtSrc, 'normalizeBcp47Locale') === false) {
    errors_demo_ui_fail('formatDateTimeIso must normalize WordPress locales (en_US) for Intl (en-US).');
}
if (strpos($errSrc, 'formatDateTimeIso') === false || strpos($errSrc, 'cfg.timezone') === false) {
    errors_demo_ui_fail('patcherly-errors.js fmtDate() must format via formatDateTimeIso with cfg.timezone.');
}
if (strpos($demoPhpSrc, 'PATCHERLY_DEMO_DT') === false) {
    errors_demo_ui_fail('demo/demo.php must localize PATCHERLY_DEMO_DT for demo Detected timestamps.');
}
if (strpos($demoJsSrc, 'formatDateTimeIso') === false) {
    errors_demo_ui_fail('patcherly-demo.js fmtDate() must use formatDateTimeIso().');
}
if (strpos($dtHelperSrc, 'patcherly_format_api_datetime_for_display') === false) {
    errors_demo_ui_fail('datetime_helpers.php must define patcherly_format_api_datetime_for_display() for Detected timestamps.');
}
if (strpos($pluginSrc, 'format_errors_list_items_for_display') === false) {
    errors_demo_ui_fail('ajax_errors_list must format created_at via format_errors_list_items_for_display().');
}
if (strpos($demoPhpSrc, 'patcherly_demo_format_dataset_datetimes') === false) {
    errors_demo_ui_fail('demo/demo.php must format Detected timestamps via patcherly_demo_format_dataset_datetimes().');
}
if (strpos($errSrc, 'Approve for patching') !== false || strpos($errSrc, 'Accept fix') !== false) {
    errors_demo_ui_fail('patcherly-errors.js must not surface retired Accept fix / Approve for patching row actions.');
}
if (strpos($fmtSrc, 'shouldSkipMessageInFullText') === false) {
    errors_demo_ui_fail('patcherly-format.js errorFullText must skip duplicate message when log_line already contains the headline (parity with dashboard errorDisplay.ts).');
}
if (strpos($fmtSrc, 'normalizeIsoForParse') === false) {
    errors_demo_ui_fail('patcherly-format.js must normalize API microsecond timestamps before Date.parse().');
}
if (strpos($fmtSrc, 'patcherly-legend-row__desc') === false || strpos($fmtSrc, 'description:') === false) {
    errors_demo_ui_fail('patcherly-format.js ACTION_LEGEND entries must include short descriptions rendered in .patcherly-legend-row__desc.');
}
if (strpos($fmtSrc, 'Approve for Analysis') !== false || strpos($fmtSrc, 'Queue this error for AI analysis') !== false) {
    errors_demo_ui_fail('patcherly-format.js ACTION_LEGEND must not use retired Approve for Analysis copy.');
}
if (strpos($pluginSrc, 'Approve for Analysis') !== false || strpos($pluginSrc, 'Queue this error for AI analysis') !== false) {
    errors_demo_ui_fail('build_action_legend_i18n() must not use retired Approve for Analysis copy.');
}
if (strpos($pluginSrc, 'build_action_legend_i18n') === false) {
    errors_demo_ui_fail('Patcherly_Connector_Plugin::build_action_legend_i18n() must exist so legend labels and descriptions are translatable.');
}
if (strpos($pluginSrc, "wp_localize_script('patcherly-format', 'PATCHERLY_FORMAT'") === false) {
    errors_demo_ui_fail('Errors page must localize PATCHERLY_FORMAT.actionLegend onto patcherly-format.js.');
}
if (strpos($fmtSrc, 'legendCopy') === false || strpos($fmtSrc, 'PATCHERLY_FORMAT.actionLegend') === false) {
    errors_demo_ui_fail('patcherly-format.js must read PATCHERLY_FORMAT.actionLegend via legendCopy() when rendering the action legend.');
}

/* ── 7. Delete shows a success/failure toast ────────────────────────────
   Deleting an error removes its row, so a transient toast confirms the
   outcome for both single-row and bulk delete. */
if (strpos($errSrc, "showToast('Error deleted.', 'success')") === false) {
    errors_demo_ui_fail('Single-row delete must call showToast() with a success message after the row is removed.');
}
if (!preg_match('/errors deleted\.[^;]*, \'success\'\);/', $errSrc)) {
    errors_demo_ui_fail('Bulk delete must call showToast() with a success message reporting how many errors were deleted.');
}
if (!preg_match("/showToast\([^)]*,\s*'error'\)/", $errSrc)) {
    errors_demo_ui_fail('Bulk delete must call showToast() with an error message when the request fails.');
}
if (strpos($uiSrc, 'function toast(') === false || strpos($uiSrc, "'aria-live', 'polite'") === false) {
    errors_demo_ui_fail('patcherly-errors-ui.js must provide toast() with an aria-live wrapper so screen readers announce outcomes.');
}
if (strpos($cssSrc, '.patcherly-toast') === false
    || strpos($cssSrc, '.patcherly-toast--success') === false
    || strpos($cssSrc, '.patcherly-toast--error') === false) {
    errors_demo_ui_fail('patcherly-connector.css must style the toast (.patcherly-toast + --success/--error variants).');
}

echo "wp test-errors-and-demo-ui.php: OK\n";
