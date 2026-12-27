/*!
 * Shared formatters for the WP plugin admin UI.
 *
 * Loaded by the Errors page (patcherly-errors.js) and the Demo page
 * (patcherly-demo.js) so the human-readable status labels, status
 * tooltips, row-action icons, and icon-button markup stay identical
 * across both - the demo page is sold as a faithful preview of the real
 * Errors page, and drift between the two has bitten reviewers in the past.
 *
 * `formatStatusLabel` / `statusBadgeHtml` mirror the dashboard's
 * lifecycle vocabulary (server/app/core/state.py :: _PREFERRED_STATUS_ORDER).
 * `errorPreviewText` / `errorFullText` mirror dashboard-next/lib/errorDisplay.ts
 * (language-aware headlines when API `message` is absent).
 * `iconHtml` / `iconButtonHtml` mirror the lucide-react icons rendered by
 * dashboard-next/.../errors/page.tsx so a paired site shows the same
 * glyphs in WP-admin as it does in app.patcherly.com. Update this file
 * + the dashboard label/icon map together when a new canonical status
 * or row action appears.
 */
(function (global) {
  if (global.PatcherlyFormat) return;
  var __ = wp.i18n.__, _n = wp.i18n._n, sprintf = wp.i18n.sprintf;

  // Pretty labels for every canonical status the server can emit. Keep the
  // copy short - these render inside table cells alongside the message.
  var STATUS_LABELS = {
    pending:                 __('Pending', 'patcherly'),
    pending_analysis:        __('Pending analysis', 'patcherly'),
    analysis_failed:         __('Analysis failed', 'patcherly'),
    analyzed:                __('Analyzed', 'patcherly'),
    awaiting_approval:       __('Ready to Patch', 'patcherly'),
    manual_review_required:  __('Manual review', 'patcherly'),
    approved:                __('Approved', 'patcherly'),
    applying:                __('Applying', 'patcherly'),
    fixed:                   __('Patched', 'patcherly'),
    failed:                  __('Apply failed', 'patcherly'),
    rolling_back:            __('Rolling back', 'patcherly'),
    rolled_back:             __('Rolled back', 'patcherly'),
    rollback_failed:         __('Rollback failed', 'patcherly'),
    dismissed:               __('Dismissed', 'patcherly'),
    ignored:                 __('Ignored', 'patcherly'),
    excluded:                __('Excluded', 'patcherly'),
    manual:                  __('Manual', 'patcherly')
  };

  // One-sentence tooltip per status - rendered via the badge `title` attribute.
  var STATUS_TOOLTIPS = {
    pending:                 __('Detected by Patcherly - waiting to be analysed by the AI.', 'patcherly'),
    pending_analysis:        __('Queued for AI analysis: Patcherly will analyse this shortly.', 'patcherly'),
    analysis_failed:         __("The AI couldn't analyse this one after automatic retries - click Retry analysis to try again.", 'patcherly'),
    analyzed:                __('Analysis finished. Check disposition badges for Insufficient context, Not patchable, Bad patch, or Source changed.', 'patcherly'),
    awaiting_approval:       __('A draft patch is ready - review it, then click Apply patch to apply it.', 'patcherly'),
    manual_review_required:  __('Patcherly wants a human eye on this one before applying any patch.', 'patcherly'),
    approved:                __('Approved: Patcherly will apply this patch on the next pass.', 'patcherly'),
    applying:                __('The drafted patch is being written to your code right now.', 'patcherly'),
    fixed:                   __('Patch applied successfully. A pre-apply backup stays on your server for rollback.', 'patcherly'),
    failed:                  __("Applying the patch failed - your code wasn't changed.", 'patcherly'),
    rolling_back:            __('Patcherly is restoring the pre-apply backup right now.', 'patcherly'),
    rolled_back:             __('Backup restored - your code is back to its pre-patch state.', 'patcherly'),
    rollback_failed:         __("Rollback didn't complete - your code wasn't reverted.", 'patcherly'),
    dismissed:               __('Read-only status - use Hide or Reject patch on new errors.', 'patcherly'),
    ignored:                 __('Hidden from the default view (Hide or reject-not-needed). Unignore to restore to pending.', 'patcherly'),
    excluded:                __('Excluded by a path rule or memory/OOM policy: Patcherly skips this one.', 'patcherly'),
    manual:                  __('Read-only status: Mark as manually patched writes Patched.', 'patcherly')
  };

  // Badge kind drives the colour pill in the status column. Buckets map to
  // .patcherly-status-badge--{ok,warn,err,neutral,ai,yellow,info} in connector CSS.
  var STATUS_KIND = {
    pending:                 'neutral',
    pending_analysis:        'ai',
    analysis_failed:         'err',
    analyzed:                'ai',
    awaiting_approval:       'ok',
    manual_review_required:  'ai',
    approved:                'ok',
    applying:                'ok',
    fixed:                   'ok',
    failed:                  'err',
    rolling_back:            'warn',
    rolled_back:             'warn',
    rollback_failed:         'err',
    dismissed:               'neutral',
    ignored:                 'neutral',
    excluded:                'neutral',
    manual:                  'info'
  };

  // Approved-row sub-states (mirror dashboard-next/lib/errorStatus.ts).
  var APPROVED_PHASE_LABELS = {
    waiting:         __('Waiting for connector', 'patcherly'),
    dispatch_failed: __('Dispatch failed', 'patcherly'),
    stalled:         __('Apply stalled', 'patcherly')
  };
  var APPROVED_PHASE_TOOLTIPS = {
    waiting:         __('Patch approved - waiting for the connector to fetch and apply it.', 'patcherly'),
    dispatch_failed: __('Apply dispatch failed - use Retry Patch to try again.', 'patcherly'),
    stalled:         __('Apply stalled - rescue ping failed or the connector is unreachable. Use Retry Patch.', 'patcherly')
  };

  var IN_FLIGHT_ERROR_STATUSES = {
    pending_analysis: true,
    approved:         true,
    applying:         true,
    rolling_back:     true
  };

  var PRE_ANALYSIS_ERROR_STATUSES = {
    pending: true,
    pending_analysis: true,
    excluded: true,
    ignored: true
  };

  var IGNORE_USER_ALLOWED_STATUSES = {
    pending: true,
    pending_analysis: true,
    analysis_failed: true,
    excluded: true,
    failed: true,
    rollback_failed: true
  };

  function dispatchFieldsFrom(item) {
    if (!item || typeof item !== 'object') return null;
    if (item.apply_dispatch_ok !== undefined || item.apply_dispatch_ok === null
      || item.apply_stalled_at || item.apply_dispatch_error || item.apply_dispatch_channel
      || item.fix_cached_on_connector || item.target_edge_rescue_blocked
      || item.executed_at || item.backup_path || item.apply_failure) {
      return item;
    }
    return null;
  }

  function resolveApprovedApplyPhase(dispatch) {
    dispatch = dispatch || {};
    if (dispatch.apply_dispatch_ok === false) return 'dispatch_failed';
    if (dispatch.apply_stalled_at) return 'stalled';
    return 'waiting';
  }

  function escHtml(s) {
    if (s == null) return '';
    return String(s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]);
    });
  }
  function isApplyingAwaitingVerification(dispatch) {
    dispatch = dispatch || {};
    return Boolean(dispatch.executed_at) && String(dispatch.backup_path || '').trim() !== '';
  }
  function isAwaitingPrMerge(dispatch) {
    dispatch = dispatch || {};
    return String(dispatch.apply_dispatch_channel || '').trim() === 'github_pr';
  }

  function formatStatusLabel(status, dispatch) {
    if (!status) return ' - ';
    if (status === 'applying' && isAwaitingPrMerge(dispatch)) {
      return __('Awaiting PR merge', 'patcherly');
    }
    if (status === 'applying' && isApplyingAwaitingVerification(dispatch)) {
      return __('Verifying patch', 'patcherly');
    }
    if (status === 'approved' && dispatch) {
      return APPROVED_PHASE_LABELS[resolveApprovedApplyPhase(dispatch)];
    }
    return STATUS_LABELS[status] || String(status).replace(/_/g, ' ');
  }
  /** Reason plus what comes next: the automatic retry, or what to do. Same copy in errorStatus.ts. */
  function applyFailureText(failure) {
    if (!failure || !failure.what) return '';
    var detail = failure.detail && failure.code === 'unknown' ? ' ' + failure.detail : '';
    if (!failure.retry_at) return (failure.what + detail + ' ' + (failure.next_step || '')).trim();
    var iso = String(failure.retry_at);
    var at = Date.parse(/(Z|[+-]\d\d:?\d\d)$/.test(iso) ? iso : iso + 'Z');
    var minutes = Math.max(1, Math.ceil((at - Date.now()) / 60000));
    /* translators: %d: number of minutes */
    return failure.what + ' ' + sprintf(_n('Patcherly tries again by itself in about %d minute.', 'Patcherly tries again by itself in about %d minutes.', minutes, 'patcherly'), minutes);
  }
  function formatStatusTooltip(status, dispatch) {
    if (status === 'applying' && isAwaitingPrMerge(dispatch)) {
      var num = dispatch && dispatch.github_pr_number;
      var url = dispatch && String(dispatch.github_pr_url || '').trim();
      if (url) {
        return num
          /* translators: 1: pull request number, 2: pull request address */
          ? sprintf(__('Waiting for GitHub PR #%1$s to merge. Open: %2$s', 'patcherly'), num, url)
          /* translators: %s: pull request address */
          : sprintf(__('Waiting for the GitHub pull request to merge. Open: %s', 'patcherly'), url);
      }
      return __('Waiting for the GitHub pull request to merge.', 'patcherly');
    }
    if (status === 'applying' && isApplyingAwaitingVerification(dispatch)) {
      return __('Patch is on your server: Patcherly is waiting for connector smoke-test confirmation.', 'patcherly');
    }
    if (status === 'approved' && dispatch) {
      var phase = resolveApprovedApplyPhase(dispatch);
      if (phase === 'dispatch_failed') {
        var err = String(dispatch.apply_dispatch_error || '').trim();
        var cacheHint = localCacheApplyFallbackHint({
          status: 'approved',
          apply_dispatch_ok: false,
          apply_dispatch_error: dispatch.apply_dispatch_error,
          fix_cached_on_connector: dispatch.fix_cached_on_connector,
          target_edge_rescue_blocked: dispatch.target_edge_rescue_blocked
        });
        if (cacheHint) return cacheHint;
        return applyFailureText(dispatch.apply_failure) || err || APPROVED_PHASE_TOOLTIPS.dispatch_failed;
      }
      return APPROVED_PHASE_TOOLTIPS[phase];
    }
    if (status === 'failed' || status === 'analyzed') {
      var why = applyFailureText(dispatch && dispatch.apply_failure);
      if (why) return why;
    }
    return STATUS_TOOLTIPS[status] || '';
  }
  function statusBadgeKind(status, dispatch) {
    if (status === 'approved' && dispatch) {
      var phase = resolveApprovedApplyPhase(dispatch);
      if (phase === 'dispatch_failed' || phase === 'stalled') return 'err';
      if (phase === 'waiting') return 'ok';
    }
    if (status === 'approved') return 'ok';
    if (status === 'applying') return 'ok';
    return STATUS_KIND[status] || 'neutral';
  }
  function statusWaitingMotion(status, dispatch) {
    if (status === 'pending_analysis') return 'pulse';
    if (status === 'applying' || status === 'rolling_back') return 'spin';
    if (status === 'approved' && dispatch && resolveApprovedApplyPhase(dispatch) === 'waiting') return 'pulse';
    return null;
  }
  function statusBadgeHtml(status, itemOrDispatch) {
    var dispatch = typeof itemOrDispatch === 'string' ? null : dispatchFieldsFrom(itemOrDispatch);
    var label = formatStatusLabel(status, dispatch);
    var kind  = statusBadgeKind(status, dispatch);
    var tip   = formatStatusTooltip(status, dispatch);
    var motion = statusWaitingMotion(status, dispatch);
    var cls = 'patcherly-status-badge patcherly-status-badge--' + kind;
    if (motion) cls += ' patcherly-status-badge--waiting patcherly-status-badge--waiting-' + motion;
    // `title` drives the OS-native tooltip on hover; aria-label keeps
    // screen readers in lockstep so the explanation isn't visual-only.
    var attrs = 'class="' + cls + '"';
    if (tip) {
      attrs += ' title="' + escHtml(tip) + '"';
      attrs += ' aria-label="' + escHtml(label + ' - ' + tip) + '"';
    }
    return '<span ' + attrs + '>' + escHtml(label) + '</span>';
  }

  function stripAllTimestampPrefixes(line) {
    var s = String(line || '').trim();
    for (;;) {
      var bracket = s.match(/^\[[^\]]+\]\s*/);
      if (!bracket) break;
      s = s.slice(bracket[0].length).trim();
    }
    return s;
  }

  var RESCUE_FATAL_RE = /^Patcherly Rescue fatal:\s*/i;
  var PHP_ON_LINE_RE = /\s+on line\s+(\d+)/gi;
  var SOURCE_ATTRIBUTION = 'Patcherly Advanced Logger';
  var EMERGENCY_SOURCE_ATTRIBUTION = 'Patcherly Emergency Logger';

  function stripRescueWrapper(line) {
    return String(line || '').replace(RESCUE_FATAL_RE, '').trim();
  }

  function normalizePhpOnLineToColon(text) {
    return String(text || '').replace(PHP_ON_LINE_RE, ':$1');
  }

  function shouldSkipMessageInFullText(item, message, logLine) {
    if (!message || !logLine) return false;
    var mLower = message.toLowerCase();
    var langKey = resolveLanguageKey(item && item.code_language);
    if (langKey === 'default') {
      var inferred = inferLanguageKeyFromBody(stripAllTimestampPrefixes(logLine));
      if (inferred) langKey = inferred;
    }
    if (langKey === 'php') {
      var stripped = normalizePhpOnLineToColon(
        stripRescueWrapper(stripAllTimestampPrefixes(logLine))
      );
      return stripped.toLowerCase().indexOf(mLower) !== -1;
    }
    return stripAllTimestampPrefixes(logLine).toLowerCase().indexOf(mLower) !== -1;
  }

  function isRescueSourced(item, logLine) {
    var ch = String((item && item.ingest_channel) || '').toLowerCase();
    if (ch === 'rescue_shutdown' || ch === 'rescue_poll') return true;
    return RESCUE_FATAL_RE.test(logLine || '');
  }

  function sourceAttributionForError(item, logLine) {
    if (isRescueSourced(item, logLine)) return EMERGENCY_SOURCE_ATTRIBUTION;
    return null;
  }

  function hasSourceAttribution(full) {
    return full.indexOf(SOURCE_ATTRIBUTION) !== -1 || full.indexOf(EMERGENCY_SOURCE_ATTRIBUTION) !== -1;
  }

  function inferLanguageKeyFromBody(body) {
    if (RESCUE_FATAL_RE.test(body) || /^PHP\s+(?:Fatal error|Parse error|Warning|Notice):/im.test(body)) {
      return 'php';
    }
    if (/^Traceback \(most recent call last\):/m.test(body)) return 'python';
    if (/^\s*at\s+\S.+\(.+:\d+:\d+\)\s*$/m.test(body)) return 'javascript';
    return null;
  }

  function resolveLanguageKey(codeLanguage) {
    var key = String(codeLanguage || '').trim().toLowerCase();
    if (key === 'php' || key === 'wordpress') return 'php';
    if (key === 'python') return 'python';
    if (key === 'javascript' || key === 'typescript' || key === 'nodejs' || key === 'node' || key === 'node.js') {
      return 'javascript';
    }
    return 'default';
  }

  function headlinePython(body) {
    var lines = String(body || '').split(/\r?\n/);
    var excRe = /^\s*([A-Z][\w.]*(?:Error|Exception)):\s*(.+)\s*$/;
    var i;
    for (i = lines.length - 1; i >= 0; i--) {
      var m = lines[i].match(excRe);
      if (m) return m[1] + ': ' + m[2].trim();
    }
    for (i = 0; i < lines.length; i++) {
      var stripped = lines[i].trim();
      if (!stripped || /^Traceback \(most recent call last\):$/i.test(stripped)) continue;
      if (stripped.indexOf('File ') === 0) continue;
      if (stripped.indexOf('raise ') === 0) continue;
      return stripped;
    }
    return lines.length ? lines[lines.length - 1].trim() : body;
  }

  function headlineJavascript(body) {
    var lines = String(body || '').split(/\r?\n/);
    var namedRe = /^\s*((?:\w+)?Error|(?:\w+)?Exception):\s+.+$/i;
    var uncaughtRe = /^\s*Uncaught\s+.+$/i;
    var frameRe = /^\s*at\s+.+\(.+:\d+:\d+\)\s*$/;
    var i;
    for (i = 0; i < lines.length; i++) {
      var stripped = lines[i].trim();
      if (!stripped) continue;
      if (namedRe.test(stripped) || uncaughtRe.test(stripped)) return stripped;
    }
    for (i = lines.length - 1; i >= 0; i--) {
      stripped = lines[i].trim();
      if (/^\w+Error:/.test(stripped)) return stripped;
    }
    for (i = 0; i < lines.length; i++) {
      stripped = lines[i].trim();
      if (stripped && !frameRe.test(stripped)) return stripped;
    }
    return lines.length ? lines[0].trim() : body;
  }

  function fallbackPreviewFromLogLine(logLine, codeLanguage) {
    var body = stripAllTimestampPrefixes(logLine);
    if (!body) return String(logLine || '').trim();
    var langKey = resolveLanguageKey(codeLanguage);
    if (langKey === 'default') {
      var inferred = inferLanguageKeyFromBody(body);
      if (inferred) langKey = inferred;
    }
    if (langKey === 'php') {
      body = stripRescueWrapper(body);
      return body.replace(/\s+on line\s+(\d+)/gi, ':$1');
    }
    if (langKey === 'python') return headlinePython(body);
    if (langKey === 'javascript') return headlineJavascript(body);
    var parts = body.split(/\r?\n/);
    for (i = 0; i < parts.length; i++) {
      if (parts[i].trim()) return parts[i].trim();
    }
    return body;
  }

  function errorPreviewText(item) {
    item = item || {};
    var message = String(item.message || '').trim();
    if (message) return message;
    var logLine = String(item.log_line || '').trim();
    if (!logLine) return '';
    return fallbackPreviewFromLogLine(logLine, item.code_language) || logLine;
  }

  function mergeErrorBody(item) {
    item = item || {};
    var logLine = String(item.log_line || '').trim();
    var traceback = String(item.traceback || '').trim();
    if (!logLine && !traceback) return '';
    if (!traceback || logLine.indexOf(traceback) !== -1) return logLine;
    if (!logLine) return traceback;
    return logLine + '\n' + traceback;
  }

  function errorFullText(item) {
    item = item || {};
    var message = String(item.message || '').trim();
    var body = mergeErrorBody(item);
    var blocks = [];
    var skipMessage = shouldSkipMessageInFullText(item, message, body);
    if (message && !skipMessage) blocks.push(message);
    if (body && (!message || body !== message)) blocks.push(body);
    var full = blocks.join('\n\n');
    var attribution = sourceAttributionForError(item, body);
    if (attribution && full && !hasSourceAttribution(full)) {
      full += '\n\n(' + attribution + ')';
    }
    return full;
  }

  // ── Row-action icons ─────────────────────────────────────────────────
  // Inline SVG (lucide stroke style) so the plugin never reaches out for
  // a webfont or sprite. Matches the icons rendered in
  // dashboard-next/.../errors/page.tsx for each ActionIcon. Keep the
  // viewBox + stroke attrs identical across icons so they line up
  // visually inside the icon-button square.
  var SVG_OPEN  = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">';
  var SVG_CLOSE = '</svg>';
  var ICON_PATHS = {
    eye:        '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    brain:      '<path d="M9 3a3 3 0 0 0-3 3 3 3 0 0 0-3 3 3 3 0 0 0 1 2.236A3 3 0 0 0 3 13a3 3 0 0 0 3 3 3 3 0 0 0 0 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3Z"/><path d="M15 3a3 3 0 0 1 3 3 3 3 0 0 1 3 3 3 3 0 0 1-1 2.236A3 3 0 0 1 21 13a3 3 0 0 1-3 3 3 3 0 0 1 0 3 3 3 0 0 1-3 3 3 3 0 0 1-3-3V6a3 3 0 0 1 3-3Z"/>',
    check:      '<path d="M20 6 9 17l-5-5"/>',
    circleCheck:'<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
    hand:       '<path d="M18 11V6a2 2 0 0 0-2-2 2 2 0 0 0-2 2"/><path d="M14 10V4a2 2 0 0 0-2-2 2 2 0 0 0-2 2v2"/><path d="M10 10.5V6a2 2 0 0 0-2-2 2 2 0 0 0-2 2v8"/><path d="M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 0 1 2.82-2.82L7 15"/>',
    shield:     '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    shieldCheck:'<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    x:          '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
    rotateCcw:  '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
    refreshCw:  '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M3 21v-5h5"/>',
    clock:      '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    trash:      '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M10 11v6"/><path d="M14 11v6"/>',
    loader:     '<path d="M21 12a9 9 0 1 1-6.219-8.56"/>',
    history:    '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>'
  };

  function iconHtml(name) {
    var path = ICON_PATHS[name];
    if (!path) return '';
    return SVG_OPEN + path + SVG_CLOSE;
  }

  /** Stage tint for waiting/busy icons (apply green, rollback amber, AI sky). */
  function waitingIconTintClass(variant) {
    if (variant === 'ai') return 'patcherly-icon-btn--waiting-ai';
    if (variant === 'warning') return 'patcherly-icon-btn--waiting-warning';
    return 'patcherly-icon-btn--waiting-success';
  }

  /**
   * Skeleton placeholder rows while the Errors table loads.
   * @param {number} rows
   * @param {number} cols
   */
  function tableSkeletonRowsHtml(rows, cols) {
    var rCount = Math.max(1, rows || 4);
    var cCount = Math.max(1, cols || 4);
    var html = '';
    for (var r = 0; r < rCount; r++) {
      html += '<tr class="patcherly-table-skeleton-row" aria-hidden="true">';
      for (var c = 0; c < cCount; c++) {
        var w = c === 0 ? '72%' : (c === cCount - 1 ? '40%' : '58%');
        html += '<td><span class="patcherly-skel-bar" style="width:' + w + '"></span></td>';
      }
      html += '</tr>';
    }
    return html;
  }

  /**
   * Square icon button matching the dashboard `ActionIcon` colour variants.
   * opts = { act (data-act for the click dispatcher), title (accessible name + tooltip),
   * icon (ICON_PATHS key), variant (info|ai|accent|success|warning|danger|muted|neutral) }.
   */
  function iconButtonHtml(opts) {
    var variant = opts.variant || 'muted';
    var title = opts.title || '';
    return '<button type="button" '
      + 'class="patcherly-icon-btn patcherly-icon-btn--' + variant + '" '
      + 'data-act="' + escHtml(opts.act || '') + '" '
      + 'title="' + escHtml(title) + '" '
      + 'aria-label="' + escHtml(title) + '">'
      + iconHtml(opts.icon || 'check')
      + '</button>';
  }


  function normalizeIsoForParse(iso) {
    if (iso == null || iso === '') return '';
    var s = String(iso).trim();
    if (s === '' || s === ' - ') return s;
    // API may emit naive UTC with microsecond precision - trim for Date.parse.
    var m = s.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)(.*)$/);
    if (m) {
      s = m[1] + '.' + (m[2].slice(0, 3) + '000').slice(0, 3) + m[3];
    }
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?$/.test(s)) {
      s += 'Z';
    }
    return s;
  }

  /** WordPress determine_locale() uses en_US; Intl expects BCP 47 (en-US). */
  function normalizeBcp47Locale(locale) {
    if (locale == null || locale === '') return undefined;
    return String(locale).replace(/_/g, '-');
  }

  function pad2(n) {
    return n < 10 ? '0' + n : '' + n;
  }

  var PHP_DATE_TOKEN_ORDER = ['Y', 'y', 'F', 'M', 'l', 'D', 'm', 'n', 'd', 'j', 'H', 'h', 'G', 'g', 'i', 's', 'A', 'a'];

  function applyPhpDateFormat(format, tokens) {
    if (!format) return '';
    var out = '';
    for (var i = 0; i < format.length; i++) {
      if (format.charAt(i) === '\\' && i + 1 < format.length) {
        out += format.charAt(i + 1);
        i++;
        continue;
      }
      var matched = false;
      for (var t = 0; t < PHP_DATE_TOKEN_ORDER.length; t++) {
        var tok = PHP_DATE_TOKEN_ORDER[t];
        if (format.substr(i, tok.length) === tok && tokens[tok] != null) {
          out += tokens[tok];
          i += tok.length - 1;
          matched = true;
          break;
        }
      }
      if (!matched) out += format.charAt(i);
    }
    return out;
  }

  /**
   * Build PHP date()/wp_date() token map for a UTC instant in the site timezone.
   * opts: { timezone, locale, hour12 }
   */
  function getWpDateTimeTokens(d, opts) {
    opts = opts || {};
    var tz = opts.timezone || undefined;
    var loc = normalizeBcp47Locale(opts.locale);
    var hour12 = typeof opts.hour12 === 'boolean' ? opts.hour12 : undefined;
    var parts = {};
    try {
      new Intl.DateTimeFormat(loc, {
        timeZone: tz,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: 'numeric',
        minute: '2-digit',
        second: '2-digit',
        hour12: hour12
      }).formatToParts(d).forEach(function (p) {
        if (p.type !== 'literal') parts[p.type] = p.value;
      });
    } catch (_) {
      return null;
    }
    var monthLong = '';
    var monthShort = '';
    var weekdayLong = '';
    var weekdayShort = '';
    try {
      monthLong = new Intl.DateTimeFormat(loc, { timeZone: tz, month: 'long' }).format(d);
      monthShort = new Intl.DateTimeFormat(loc, { timeZone: tz, month: 'short' }).format(d);
      weekdayLong = new Intl.DateTimeFormat(loc, { timeZone: tz, weekday: 'long' }).format(d);
      weekdayShort = new Intl.DateTimeFormat(loc, { timeZone: tz, weekday: 'short' }).format(d);
    } catch (_) {}
    var y = parseInt(parts.year, 10);
    var m = parseInt(parts.month, 10);
    var day = parseInt(parts.day, 10);
    var minute = parseInt(parts.minute, 10);
    var second = parseInt(parts.second || '0', 10);
    var hourParsed = parseInt(parts.hour, 10);
    var dayPeriod = (parts.dayPeriod || '').toLowerCase();
    var hour24 = hourParsed;
    if (hour12 === true) {
      if (dayPeriod === 'pm' && hourParsed < 12) hour24 = hourParsed + 12;
      else if (dayPeriod === 'am' && hourParsed === 12) hour24 = 0;
    }
    var hour12v = hour24 % 12;
    if (hour12v === 0) hour12v = 12;
    var ampm = dayPeriod || (hour24 < 12 ? 'am' : 'pm');
    return {
      Y: '' + y,
      y: pad2(y % 100),
      F: monthLong,
      M: monthShort,
      l: weekdayLong,
      D: weekdayShort,
      m: pad2(m),
      n: '' + m,
      d: pad2(day),
      j: '' + day,
      g: '' + hour12v,
      h: pad2(hour12v),
      G: '' + hour24,
      H: pad2(hour24),
      i: pad2(minute),
      s: pad2(second),
      a: ampm,
      A: ampm.toUpperCase()
    };
  }

  /**
   * Format a UTC ISO timestamp using the site timezone (Settings → General).
   * opts: { timezone, locale, hour12, date_format, time_format }
   */
  function formatDateTimeIso(iso, opts) {
    opts = opts || {};
    if (iso == null || iso === '') return ' - ';
    var raw = String(iso);
    // Already formatted by PHP (ajax_errors_list) - no ISO "T" separator.
    if (raw.indexOf('T') === -1 && raw.indexOf(' - ') === -1) {
      return raw;
    }
    try {
      var d = new Date(normalizeIsoForParse(raw));
      if (isNaN(d.getTime())) return raw;
      var dateFmt = opts.date_format;
      var timeFmt = opts.time_format;
      if (dateFmt && timeFmt) {
        var tokens = getWpDateTimeTokens(d, opts);
        if (tokens) {
          return applyPhpDateFormat(dateFmt, tokens) + ' ' + applyPhpDateFormat(timeFmt, tokens);
        }
      }
      var intlOpts = {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit'
      };
      if (opts.timezone) intlOpts.timeZone = opts.timezone;
      if (typeof opts.hour12 === 'boolean') intlOpts.hour12 = opts.hour12;
      return new Intl.DateTimeFormat(normalizeBcp47Locale(opts.locale), intlOpts).format(d);
    } catch (_) {
      return raw;
    }
  }

  // Action legend - shared by the Errors and Demo pages. Mirrors the v2 groups in
  // dashboard ErrorsActionLegend.tsx (LEGEND_ACTION_GROUPS_V2): the next-step button in
  // each row, the row icons, and the error panel buttons. Copy comes from
  // build_action_legend_i18n() in patcherly.php (same keys).
  var ACTION_LEGEND_GROUPS = [
    {
      id: 'row_button',
      title: __('Next step in each row', 'patcherly'),
      items: [
        { key: 'analyze', button: 'ai', label: __('Analyze with AI', 'patcherly'), description: __('Ask the AI to find the cause and write a patch.', 'patcherly') },
        { key: 'retry_analysis', button: 'ai', label: __('Retry analysis', 'patcherly'), description: __('Run the analysis again after it failed.', 'patcherly') },
        { key: 're_analyze', button: 'ai', label: __('Re-analyze', 'patcherly'), description: __('Ask for a better patch when the last one was wrong.', 'patcherly') },
        { key: 'preview_fix', button: 'success', label: __('Preview patch', 'patcherly'), description: __('See the exact code change, then apply it from the error panel.', 'patcherly') },
        { key: 'retry_apply', button: 'success', label: __('Retry Patch', 'patcherly'), description: __('Try applying again when it did not finish.', 'patcherly') },
        { key: 'rollback_fix', button: 'warning', label: __('Rollback patch', 'patcherly'), description: __('Undo the patch by restoring the backup taken before it.', 'patcherly') },
        { key: 'unignore', button: 'ghost', label: __('Unignore', 'patcherly'), description: __('Bring an ignored error back to the main list.', 'patcherly') }
      ]
    },
    {
      id: 'row_icons',
      title: __('Row icons', 'patcherly'),
      items: [
        { key: 'open', icon: 'eye', variant: 'neutral', label: __('Click the row', 'patcherly'), description: __('Open the error panel: overview, analysis and patch.', 'patcherly') },
        { key: 'ignore', icon: 'x', variant: 'muted', label: __('Hide Error & Ignore', 'patcherly'), description: __('Hide it from the main list. Shown when you point at the row.', 'patcherly') },
        { key: 'delete', icon: 'trash', variant: 'muted', label: __('Delete', 'patcherly'), description: __('Remove an error that was never patched. Shown when you point at the row.', 'patcherly') },
        { key: 'in_progress', icon: 'loader', variant: 'success', busy: true, label: __('Working', 'patcherly'), description: __('Analysis, apply or rollback is running.', 'patcherly') },
        { key: 'waiting_for_connector', icon: 'clock', variant: 'success', waiting: 'pulse', label: __('Waiting', 'patcherly'), description: __('Approved: waiting for your site\u2019s connector to pick it up.', 'patcherly') }
      ]
    },
    {
      id: 'panel',
      title: __('Error panel', 'patcherly'),
      items: [
        { key: 'approve_fix', button: 'primary', icon: 'check', label: __('Apply patch', 'patcherly'), description: __('Apply the patch on your site, or open a GitHub pull request when Repo PRs are on.', 'patcherly') },
        { key: 'reject_patch_close', button: 'danger', icon: 'x', label: __('Reject patch', 'patcherly'), description: __('Turn the patch down.', 'patcherly') },
        { key: 'mark_fixed', button: 'warning', icon: 'hand', label: __('Mark as manually patched', 'patcherly'), description: __('Close it because you fixed it yourself.', 'patcherly') },
        { key: 'ignore_error', button: 'ghost', icon: 'x', label: __('Ignore error', 'patcherly'), description: __('Hide a pending error from the main list.', 'patcherly') },
        { key: 'delete_error', button: 'danger', icon: 'trash', label: __('Delete error', 'patcherly'), description: __('Remove an error that was never patched.', 'patcherly') }
      ]
    }
  ];

  function legendCopy(item) {
    var cfg = (global.PATCHERLY_FORMAT && global.PATCHERLY_FORMAT.actionLegend) || {};
    var t = item.key && cfg[item.key];
    return {
      label: (t && t.label) || item.label,
      description: (t && t.description) || item.description
    };
  }



  function legendHelpFooter(href, label) {
    return '<p class="patcherly-legend-help">'
      + '<a href="' + escHtml(href) + '" target="_blank" rel="noopener noreferrer">'
      + escHtml(label)
      + '</a></p>';
  }

  function legendUiCopy() {
    var ui = (global.PATCHERLY_FORMAT && global.PATCHERLY_FORMAT.legendUi) || {};
    return {
      actionIconsTitle: ui.actionIconsTitle || 'Actions',
      statusBadgesTitle: ui.statusBadgesTitle || 'Status badges',
      button: ui.button || 'Legend',
      title: ui.title || 'What the badges and buttons mean',
      intro: ui.intro || 'Status badges show where each error is. Actions are the buttons in each row and in the error panel.',
      close: ui.close || 'Close'
    };
  }

  function dispositionCopy() {
    return (global.PATCHERLY_FORMAT && global.PATCHERLY_FORMAT.disposition) || {};
  }
  function dText(key, fallback) {
    var v = dispositionCopy()[key];
    return (v != null && String(v).trim()) ? String(v) : fallback;
  }

  function uiText(key, fallback) {
    var ui = (global.PATCHERLY_FORMAT && global.PATCHERLY_FORMAT.errorsUi) || {};
    return ui[key] || fallback;
  }

  /** One legend section: heading + "badge or icon | meaning" rows. */
  function legendSectionHtml(title, rowsHtml) {
    return '<section class="patcherly-legend-section">'
      + '<h3 class="patcherly-legend-section__title">' + escHtml(title) + '</h3>'
      + '<ul class="patcherly-legend-rows">' + rowsHtml + '</ul>'
      + '</section>';
  }
  function legendRowHtml(leftHtml, desc) {
    return '<li class="patcherly-legend-row"><span class="patcherly-legend-row__key">' + leftHtml + '</span>'
      + '<span class="patcherly-legend-row__desc">' + escHtml(desc || '') + '</span></li>';
  }

  /** Legend key: a button like the row/panel one, or the row icon. */
  function actionLegendMarkHtml(item, label) {
    if (item.button) {
      return '<span class="patcherly-btn patcherly-btn--sm patcherly-btn--' + item.button + ' patcherly-btn--static" aria-hidden="true">'
        + (item.icon ? iconHtml(item.icon) : '') + '<span>' + escHtml(label) + '</span></span>';
    }
    var cls = 'patcherly-icon-btn patcherly-icon-btn--static';
    if (item.busy || item.waiting) {
      cls += ' ' + waitingIconTintClass(item.variant);
      if (item.busy) cls += ' is-busy';
      if (item.waiting === 'pulse') cls += ' patcherly-icon-btn--waiting-pulse';
    } else {
      cls += ' patcherly-icon-btn--' + item.variant;
    }
    return '<span class="' + cls + '" aria-hidden="true">' + iconHtml(item.icon) + '</span>'
      + '<span class="patcherly-legend-row__label">' + escHtml(label) + '</span>';
  }

  function actionsLegendHtml() {
    var html = '<div class="patcherly-actions-legend">';
    ACTION_LEGEND_GROUPS.forEach(function (group) {
      var rows = '';
      group.items.forEach(function (item) {
        var copy = legendCopy(item);
        rows += legendRowHtml(actionLegendMarkHtml(item, copy.label), copy.description);
      });
      html += legendSectionHtml(group.title, rows);
    });
    html += legendHelpFooter('https://help.patcherly.com/error-management/approving-fixes/', __('Approving patches in Help', 'patcherly'));
    return html + '</div>';
  }

  // Status-column legend - mirrors dashboard-next/lib/errorStatus.ts ERROR_STATUS_LEGEND_COLUMNS.
  var STATUS_LEGEND_COLUMNS = [
    {
      id: 'detect',
      title: __('Detect and analyze', 'patcherly'),
      entries: [
        { key: 'pending', status: 'pending', blurb: __('Found on your site, waiting for AI analysis.', 'patcherly') },
        { key: 'pending_analysis', status: 'pending_analysis', blurb: __('In the queue for AI analysis.', 'patcherly') },
        { key: 'analysis_retrying', status: 'pending_analysis', flag: 'analysis_retrying', blurb: __('The analysis hit a temporary problem. Patcherly retries it on its own and the badge counts the tries.', 'patcherly') },
        { key: 'analyzed', status: 'analyzed', blurb: __('AI analysis finished. When there is no patch, a second badge says why.', 'patcherly') },
        { key: 'insufficient_context', status: 'analyzed', flag: 'insufficient_context', blurbKey: 'insufficient_context_blurb', blurb: __('The AI needs more source code. Use Provide materials on your dashboard to paste the files it asked for.', 'patcherly') },
        { key: 'not_patchable', status: 'analyzed', flag: 'not_patchable', blurbKey: 'not_patchable_blurb', blurb: __('The AI could not write a safe patch. Fix it yourself, then Mark fixed or Delete.', 'patcherly') },
        { key: 'bad_patch', status: 'analyzed', flag: 'bad_patch', blurbKey: 'bad_patch_blurb', blurb: __('The patch was rejected as wrong. Re-analyze for a better one.', 'patcherly') },
        { key: 'source_changed', status: 'analyzed', flag: 'source_changed', blurbKey: 'source_changed_blurb', blurb: __('The code changed since the error was logged. Mark fixed if that solved it, or Delete.', 'patcherly') },
        { key: 'stale_patch', status: 'analyzed', flag: 'stale_patch', blurbKey: 'stale_patch_blurb', blurb: __('The file changed after the patch was written, so it can\u2019t be applied. Mark fixed or Delete.', 'patcherly') },
        { key: 'awaiting_approval', status: 'awaiting_approval', blurb: __('A patch is ready. Review it, then approve to apply.', 'patcherly') },
        { key: 'analysis_failed', status: 'analysis_failed', blurb: __('The AI could not analyze it. Use Retry analysis.', 'patcherly') },
        { key: 'manual_review_required', status: 'manual_review_required', blurb: __('Needs your decision before anything is applied.', 'patcherly') }
      ]
    },
    {
      id: 'apply',
      title: __('Apply', 'patcherly'),
      entries: [
        { key: 'approved_waiting', status: 'approved', dispatch: { apply_dispatch_ok: true }, blurb: __('Approved, waiting for your site\u2019s connector to pick it up.', 'patcherly') },
        { key: 'applying', status: 'applying', blurb: __('The patch is being written on your server.', 'patcherly') },
        { key: 'applying_verifying', status: 'applying', dispatch: { executed_at: '1970-01-01T00:00:00Z', backup_path: 'backup' }, blurb: __('The patch is on your server. Waiting for the connector to confirm the site still works.', 'patcherly') },
        { key: 'awaiting_pr_merge', status: 'applying', dispatch: { apply_dispatch_channel: 'github_pr' }, blurb: __('A GitHub pull request is open. Merge it to apply the patch.', 'patcherly') },
        { key: 'fixed', status: 'fixed', blurb: __('The patch was applied.', 'patcherly') },
        { key: 'manually_fixed', status: 'fixed', flag: 'manually_fixed', blurb: __('Closed as fixed by you.', 'patcherly') },
        { key: 'approved_dispatch_failed', status: 'approved', dispatch: { apply_dispatch_ok: false }, blurb: __('Could not reach the connector. Use Retry patch.', 'patcherly') },
        { key: 'approved_stalled', status: 'approved', dispatch: { apply_stalled_at: '1970-01-01T00:00:00Z' }, blurb: __('The connector did not answer in time. Use Retry patch.', 'patcherly') },
        { key: 'failed', status: 'failed', blurb: __('Applying failed. Your code was not changed.', 'patcherly') }
      ]
    },
    {
      id: 'rollback',
      title: __('Rollback', 'patcherly'),
      entries: [
        { key: 'rolling_back', status: 'rolling_back', blurb: __('Restoring the backup taken before the patch.', 'patcherly') },
        { key: 'rolled_back', status: 'rolled_back', blurb: __('Backup restored. Your code is back as it was.', 'patcherly') },
        { key: 'rollback_failed', status: 'rollback_failed', blurb: __('The backup could not be restored. Check the site.', 'patcherly') }
      ]
    },
    {
      id: 'other',
      title: __('Other', 'patcherly'),
      entries: [
        { key: 'suspicious', flag: 'suspicious', blurb: __('Quarantined: the error looked unsafe for the AI (possible prompt injection). Do not apply.', 'patcherly') },
        { key: 'ignored', status: 'ignored', blurb: __('Hidden from the main list.', 'patcherly') },
        { key: 'patch_not_needed', status: 'ignored', flag: 'patch_not_needed', blurb: __('You rejected the patch as not needed. It stays in the Ignored list.', 'patcherly') },
        {
          key: 'excluded',
          status: 'excluded',
          blurb: __('Skipped by a path rule or a memory limit rule, so it is not analyzed. Hover the badge for the cause.', 'patcherly')
        },
        // Legacy dismissed/manual omitted from legend; labels remain for old-row badges.
      ]
    }
  ];

  /** Badge(s) a row shows for a status legend entry (status pill + disposition badge). */
  function statusLegendBadgeHtml(entry) {
    var badgeHtml;
    if (entry.flag === 'suspicious') {
      badgeHtml = '<span class="patcherly-status-badge patcherly-status-badge--err" title="'
        + escHtml(uiText('suspicious_title', __('Quarantined - prompt-injection markers detected; patch must not be applied', 'patcherly')))
        + '">' + escHtml(uiText('suspicious', __('Suspicious', 'patcherly'))) + '</span>';
    } else if (entry.flag === 'patch_not_needed') {
      badgeHtml = statusBadgeHtml('ignored')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('patch_not_needed_title', 'AI patch rejected as not needed - kept in the ignored list'))
        + '">' + escHtml(dText('patch_not_needed', 'Patch not needed')) + '</span>';
    } else if (entry.flag === 'insufficient_context') {
      badgeHtml = statusBadgeHtml('analyzed')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('insufficient_context_title', 'Analysis finished but could not gather enough source context to propose a patch. When Patcherly lists the needed files, use Provide materials to paste them and continue.'))
        + '">' + escHtml(dText('insufficient_context', 'Insufficient context')) + '</span>';
    } else if (entry.flag === 'not_patchable') {
      badgeHtml = statusBadgeHtml('analyzed')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('not_patchable_title', 'Analysis finished without a draft patch.'))
        + '">' + escHtml(dText('not_patchable', 'Not patchable')) + '</span>';
    } else if (entry.flag === 'bad_patch') {
      badgeHtml = statusBadgeHtml('analyzed')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--err" title="'
        + escHtml(dText('bad_patch_title', 'AI patch rejected as wrong - re-analyze for a better patch'))
        + '">' + escHtml(dText('bad_patch', 'Bad patch')) + '</span>';
    } else if (entry.flag === 'source_changed') {
      badgeHtml = statusBadgeHtml('analyzed')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('source_changed_title', 'Logged code no longer matches the file - Mark fixed or Delete'))
        + '">' + escHtml(dText('source_changed', 'Source changed')) + '</span>';
    } else if (entry.flag === 'stale_patch') {
      badgeHtml = statusBadgeHtml('analyzed')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('stale_patch_title', 'Live file no longer matches the patch pre-image - Mark fixed or Delete'))
        + '">' + escHtml(dText('stale_patch', 'Stale patch')) + '</span>';
    } else if (entry.flag === 'analysis_retrying') {
      badgeHtml = statusBadgeHtml('pending_analysis')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--info">'
        + escHtml(analysisRetryingBadgeLabel({ analysis_retry_scheduled: true }))
        + '</span>';
    } else if (entry.flag === 'manually_fixed') {
      badgeHtml = statusBadgeHtml('fixed')
        + ' '
        + '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('manually_fixed_title', 'Resolved without applying the AI patch through Patcherly'))
        + '">' + escHtml(dText('manually_fixed', 'Manually fixed')) + '</span>';
    } else {
      badgeHtml = statusBadgeHtml(entry.status, entry.dispatch);
    }
    return badgeHtml;
  }

  function statusLegendHtml() {
    var html = '<div class="patcherly-status-legend">';
    STATUS_LEGEND_COLUMNS.forEach(function (col) {
      var rows = '';
      col.entries.forEach(function (entry) {
        var blurb = (entry.blurbKey ? dText(entry.blurbKey, entry.blurb) : null)
          || entry.blurb
          || (entry.status ? formatStatusTooltip(entry.status, entry.dispatch) : '');
        rows += legendRowHtml(statusLegendBadgeHtml(entry), blurb);
      });
      html += legendSectionHtml(col.title, rows);
    });
    html += legendHelpFooter('https://help.patcherly.com/error-management/understanding-errors/', __('Error statuses in Help', 'patcherly'));
    return html + '</div>';
  }

  /**
   * Toolbar "Legend" button: opens a side drawer with the status badge and action icon
   * legends (tabs). Shared by the Errors and Demo pages.
   */
  function bindLegendButton(buttonId) {
    var btn = document.getElementById(buttonId);
    if (!btn) return;
    var copy = legendUiCopy();
    var drawer = null;
    function show(tab) {
      drawer.querySelectorAll('.patcherly-legend-drawer__tab').forEach(function (t) {
        var on = t.getAttribute('data-tab') === tab;
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.classList.toggle('is-active', on);
      });
      drawer.querySelector('.patcherly-legend-drawer__body').innerHTML =
        tab === 'actions' ? actionsLegendHtml() : statusLegendHtml();
    }
    function close() {
      if (drawer) drawer.hidden = true;
      btn.setAttribute('aria-expanded', 'false');
      if (btn.focus) btn.focus();
    }
    function build() {
      drawer = document.createElement('div');
      drawer.className = 'patcherly-legend-drawer';
      drawer.setAttribute('role', 'dialog');
      drawer.setAttribute('aria-modal', 'true');
      drawer.setAttribute('aria-labelledby', buttonId + '-title');
      drawer.innerHTML = '<div class="patcherly-legend-drawer__backdrop" data-close="1"></div>'
        + '<aside class="patcherly-legend-drawer__panel" tabindex="-1">'
        + '<header class="patcherly-legend-drawer__head">'
        + '<div><h2 id="' + escHtml(buttonId) + '-title">' + escHtml(copy.title) + '</h2>'
        + '<p>' + escHtml(copy.intro) + '</p></div>'
        + '<button type="button" class="button-link patcherly-legend-drawer__close" data-close="1" aria-label="' + escHtml(copy.close) + '">\u2715</button>'
        + '</header>'
        + '<div class="patcherly-legend-drawer__tabs" role="tablist">'
        + '<button type="button" role="tab" class="patcherly-legend-drawer__tab" data-tab="statuses">' + escHtml(copy.statusBadgesTitle) + '</button>'
        + '<button type="button" role="tab" class="patcherly-legend-drawer__tab" data-tab="actions">' + escHtml(copy.actionIconsTitle) + '</button>'
        + '</div>'
        + '<div class="patcherly-legend-drawer__body"></div>'
        + '</aside>';
      document.body.appendChild(drawer);
      drawer.addEventListener('click', function (e) {
        var t = e.target;
        if (t && t.getAttribute && t.getAttribute('data-close') === '1') close();
        var tab = t && t.closest ? t.closest('.patcherly-legend-drawer__tab') : null;
        if (tab) show(tab.getAttribute('data-tab'));
      });
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && drawer && !drawer.hidden) close();
      });
    }
    btn.setAttribute('aria-haspopup', 'dialog');
    btn.setAttribute('aria-expanded', 'false');
    btn.addEventListener('click', function () {
      if (!drawer) build();
      show('statuses');
      drawer.hidden = false;
      btn.setAttribute('aria-expanded', 'true');
      var panel = drawer.querySelector('.patcherly-legend-drawer__panel');
      if (panel && panel.focus) panel.focus();
    });
  }

  // ── AI confidence ────────────────────────────────────────────────────
  // Mirrors dashboard-next/lib/errorWorkflowActions.ts. Confidence is stored
  // 0..100 upstream, but be defensive about a 0..1 fraction. Never exceeds
  // 100%. Tone grades against the apply threshold (default 90%): high >=
  // threshold, medium >= half threshold, low below.
  var DEFAULT_FIX_MIN_CONFIDENCE = 0.9;
  function normalizeConfidence(value) {
    if (value === null || value === undefined || value === '') return null;
    var x = Number(value);
    if (!isFinite(x)) return null;
    var unit = x > 1 ? x / 100 : x;
    return Math.max(0, Math.min(1, unit));
  }
  function formatConfidencePercent(value) {
    var n = normalizeConfidence(value);
    if (n === null) return ' - ';
    return Math.round(n * 100) + '%';
  }
  function confidenceTone(value, threshold) {
    var n = normalizeConfidence(value);
    if (n === null) return null;
    var t = typeof threshold === 'number' && threshold > 0 ? threshold : DEFAULT_FIX_MIN_CONFIDENCE;
    if (n >= t) return 'high';
    if (n >= t / 2) return 'medium';
    return 'low';
  }

  // ── Apply dispatch workflow (mirror dashboard-next/lib/errorWorkflowActions.ts) ──
  function isInFlightErrorStatus(status) {
    return Boolean(IN_FLIGHT_ERROR_STATUSES[(status || '').trim()]);
  }
  function hasInFlightError(items) {
    if (!Array.isArray(items)) return false;
    for (var i = 0; i < items.length; i++) {
      if (isInFlightErrorStatus(items[i] && items[i].status)) return true;
    }
    return false;
  }
  /** Poll only while status can change without operator action (not dispatch-failed approved rows). */
  function needsActivePolling(items) {
    if (!Array.isArray(items)) return false;
    for (var i = 0; i < items.length; i++) {
      var item = items[i] || {};
      var st = (item.status || '').trim();
      if (st === 'pending_analysis' || st === 'applying' || st === 'rolling_back') {
        return true;
      }
      if (st === 'approved') {
        if (item.apply_dispatch_ok === false || item.apply_stalled_at) {
          continue;
        }
        return true;
      }
    }
    return false;
  }
  function errorMayHaveAnalysisRecord(status) {
    return !PRE_ANALYSIS_ERROR_STATUSES[(status || 'pending').trim()];
  }
  function isPatchReadyStatus(status) {
    var st = (status || 'pending').trim();
    return st === 'awaiting_approval' || st === 'manual_review_required';
  }
  function analysisRetryingBadgeLabel(error) {
    error = error || {};
    if (!error.analysis_retry_scheduled) return '';
    var n = Number(error.analysis_retry_count);
    var max = Number(error.analysis_retry_max);
    if (isFinite(n) && n > 0 && isFinite(max) && max > 0) {
      /* translators: 1: attempt number, 2: maximum number of attempts */
      return sprintf(__('Retrying analysis (%1$s/%2$s)', 'patcherly'), n, max);
    }
    return __('Retrying analysis', 'patcherly');
  }
  function analysisRetryOverdueHint(error) {
    error = error || {};
    if (!error.analysis_retry_overdue) return '';
    return __('Automatic retry is overdue: Patcherly will re-enqueue shortly. Use Retry analysis to run now.', 'patcherly');
  }
  function excludedPathRuleLine(error) {
    error = error || {};
    if (!error.excluded_reason) return '';
    var slug = String(error.excluded_reason || '').trim();
    var reason = String(error.excluded_reason_display || error.excluded_reason || '').trim();
    if (!reason) return '';
    /* translators: %s: why the error was excluded */
    var line = sprintf(slug === 'memory' ? __('Excluded: %s', 'patcherly') : __('Path rule: %s', 'patcherly'), reason);
    if (error.excluded_path) line += ' - ' + String(error.excluded_path);
    var tip = String(error.cause_class_display || '').trim();
    if (tip) line += ' - ' + tip;
    return line;
  }
  var CAUSE_CLASS_BADGE_LABELS = {
    schema_mismatch: __('Schema mismatch', 'patcherly'),
    db_connection: __('DB connection', 'patcherly'),
    disk_or_io: __('Disk / IO', 'patcherly'),
    memory: __('Out of memory', 'patcherly'),
    timeout: __('Timeout', 'patcherly')
  };
  function causeClassBadgeHtml(error) {
    error = error || {};
    if ((error.status || '').trim() !== 'excluded') return '';
    var tip = String(error.cause_class_display || '').trim();
    if (!tip) return '';
    var label =
      CAUSE_CLASS_BADGE_LABELS[String(error.cause_class || '').trim()] ||
      dText('cause_tip', __('Cause tip', 'patcherly'));
    var attrs = 'class="patcherly-status-badge patcherly-status-badge--warn"';
    attrs += ' title="' + escHtml(tip) + '"';
    attrs += ' aria-label="' + escHtml(label + ' - ' + tip) + '"';
    return '<span ' + attrs + '>' + escHtml(label) + '</span>';
  }
  function isInsufficientContextError(error) {
    if (!isNotPatchableError(error)) return false;
    return String(error.no_patch_code || '').trim() === 'insufficient_context';
  }
  function isFinalNotPatchableError(error) {
    return isNotPatchableError(error) && !isInsufficientContextError(error);
  }
  function hasConcludedNoDraftDisposition(error) {
    return isNotPatchableError(error) || isSourceChangedError(error) || isBadPatchError(error);
  }
  /** No-draft disposition pill — Insufficient context or Not patchable (parity with dashboard). */
  function notPatchableBadgeHtml(error) {
    error = error || {};
    if (!isNotPatchableError(error)) return '';
    if (error.suspicious) return '';
    var tip = String(error.analysis_reason_display || '').trim()
      || tenantSafeNoPatchCopy(error.no_patch_code)
      || (isInsufficientContextError(error)
        ? dText('insufficient_context_title', 'Analysis finished but could not gather enough source context to propose a patch. When Patcherly lists the needed files, use Provide materials to paste them and continue.')
        : dText('not_patchable_title', 'Analysis finished without a draft patch.'));
    var label = isInsufficientContextError(error)
      ? dText('insufficient_context', 'Insufficient context')
      : dText('not_patchable', 'Not patchable');
    var attrs = 'class="patcherly-status-badge patcherly-status-badge--warn"';
    attrs += ' title="' + escHtml(tip) + '"';
    attrs += ' aria-label="' + escHtml(label) + '"';
    return '<span ' + attrs + '>' + escHtml(label) + '</span>';
  }
  var IGNORE_REASON_REJECT_NOT_NEEDED = 'reject_patch_not_needed';
  function isPatchNotNeededError(error) {
    error = error || {};
    if ((error.status || '').trim() !== 'ignored') return false;
    if (String(error.ignore_reason || '').trim() === IGNORE_REASON_REJECT_NOT_NEEDED) return true;
    return String(error.resolution || '').trim() === 'not_needed';
  }
  function isBadPatchError(error) {
    error = error || {};
    if ((error.status || '').trim() !== 'analyzed') return false;
    var resolution = String(error.resolution || '').trim();
    if (
      resolution !== 'patch_wrong' &&
      resolution !== 'analysis_wrong' &&
      resolution !== 'both_wrong'
    ) {
      return false;
    }
    var path = String(error.resolution_path || '').trim();
    return !path || path === 'reject_patch' || path === 'auto_noop_gate' || path === 'apply_parity';
  }
  function isSourceChangedError(error) {
    error = error || {};
    if ((error.status || '').trim() !== 'analyzed') return false;
    if (String(error.resolution || '').trim() !== 'source_changed') return false;
    var path = String(error.resolution_path || '').trim();
    return !path || path === 'source_parity' || path === 'apply_parity';
  }
  function isStalePatchError(error) {
    if (!isSourceChangedError(error)) return false;
    return String((error && error.resolution_path) || '').trim() === 'apply_parity';
  }
  function isManuallyFixedError(error) {
    error = error || {};
    if ((error.status || '').trim() !== 'fixed') return false;
    var resolution = String(error.resolution || '').trim();
    if (resolution === 'manual_suggestion' || resolution === 'manual_own') return true;
    return String(error.resolution_path || '').trim() === 'mark_fixed';
  }
  function patchNotNeededBadgeHtml(error) {
    if (!isPatchNotNeededError(error)) return '';
    return '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
      + escHtml(dText('patch_not_needed_title', 'AI patch rejected as not needed - kept in the ignored list'))
      + '" aria-label="' + escHtml(dText('patch_not_needed', 'Patch not needed')) + '">'
      + escHtml(dText('patch_not_needed', 'Patch not needed')) + '</span>';
  }
  function badPatchBadgeHtml(error) {
    if (!isBadPatchError(error)) return '';
    return '<span class="patcherly-status-badge patcherly-status-badge--err" title="'
      + escHtml(dText('bad_patch_title', 'AI patch rejected as wrong - re-analyze for a better patch'))
      + '" aria-label="' + escHtml(dText('bad_patch', 'Bad patch')) + '">'
      + escHtml(dText('bad_patch', 'Bad patch')) + '</span>';
  }
  function sourceChangedBadgeHtml(error) {
    if (!isSourceChangedError(error)) return '';
    if (isStalePatchError(error)) {
      return '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
        + escHtml(dText('stale_patch_title', 'Live file no longer matches the patch pre-image - Mark fixed or Delete'))
        + '" aria-label="' + escHtml(dText('stale_patch', 'Stale patch')) + '">'
        + escHtml(dText('stale_patch', 'Stale patch')) + '</span>';
    }
    return '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
      + escHtml(dText('source_changed_title', 'Logged code no longer matches the file - Mark fixed or Delete'))
      + '" aria-label="' + escHtml(dText('source_changed', 'Source changed')) + '">'
      + escHtml(dText('source_changed', 'Source changed')) + '</span>';
  }
  function manuallyFixedBadgeHtml(error) {
    if (!isManuallyFixedError(error)) return '';
    return '<span class="patcherly-status-badge patcherly-status-badge--warn" title="'
      + escHtml(dText('manually_fixed_title', 'Resolved without applying the AI patch through Patcherly'))
      + '" aria-label="' + escHtml(dText('manually_fixed', 'Manually fixed')) + '">'
      + escHtml(dText('manually_fixed', 'Manually fixed')) + '</span>';
  }
  /** Row tint class - parity with dashboard errorRowTintClassForError (warning = rollback orange). */
  function errorRowTintClass(error) {
    error = error || {};
    var parts = [];
    var st = (error.status || '').trim();
    if (isBadPatchError(error) || st === 'failed' || (st === 'approved' && error.apply_dispatch_ok === false)) {
      parts.push('patcherly-errors-row--tint-err');
    } else if (isManuallyFixedError(error) || isPatchNotNeededError(error) || isSourceChangedError(error) || st === 'rolled_back') {
      parts.push('patcherly-errors-row--tint-warn');
    } else if (st === 'fixed') {
      parts.push('patcherly-errors-row--tint-ok');
    } else if (st === 'analyzed' || st === 'awaiting_approval' || st === 'manual_review_required') {
      parts.push('patcherly-errors-row--tint-ai');
    }
    if (st === 'excluded') parts.push('patcherly-errors-row--excluded');
    return parts.join(' ');
  }
  function canShowRejectPatchAction(status) {
    return isPatchReadyStatus(status);
  }
  /** Approve when Ready to Patch - do not require fix_path (parity with dashboard). */
  function canShowApproveFixAction(error) {
    error = error || {};
    if (error.suspicious) return false;
    if (isBadPatchError(error)) return false;
    var st = (error.status || '').trim();
    return isPatchReadyStatus(st);
  }
  /** Not patchable - analyzed + durable no_patch_code (parity with dashboard). */
  function isNotPatchableError(error) {
    error = error || {};
    if ((error.status || '').trim() !== 'analyzed') return false;
    if (isBadPatchError(error)) return false;
    if (isSourceChangedError(error)) return false;
    return !!String(error.no_patch_code || '').trim();
  }
  var NO_PATCH_COPY = {
    insufficient_context: __('Analysis finished but could not gather enough source context to propose a patch. When Patcherly lists the needed files, use Provide materials to paste them and continue.', 'patcherly'),
    ai_declined: __('Analysis finished without a safe patch proposal. You can mark the error fixed or delete it.', 'patcherly'),
    empty_fix: __('Analysis finished without a draft patch. You can mark the error fixed or delete it.', 'patcherly'),
    file_context_unavailable: __('Could not read the error file on the site. Confirm it exists under the app root the connector can access and is readable.', 'patcherly'),
    missing_stack: __('AI analysis was skipped: the log has no stacktrace and the failing line throws this error on purpose, so the cause is not visible. If it happens again with a stacktrace, it returns to Pending.', 'patcherly')
  };
  function tenantSafeNoPatchCopy(code) {
    var key = String(code || '').trim();
    if (!key) return null;
    return NO_PATCH_COPY[key] || __('Analysis finished without a draft patch.', 'patcherly');
  }
  /** Empty-state for Analysis modal when no draft fix — never ask to Analyze after a concluded disposition. */
  function fixPreviewEmptyStateMessage(error) {
    error = error || {};
    if (isStalePatchError(error)) {
      return dText('stale_patch_title', 'Live file no longer matches the patch pre-image - Mark fixed or Delete');
    }
    if (isSourceChangedError(error)) {
      return dText('source_changed_title', 'Logged code no longer matches the file - Mark fixed or Delete');
    }
    if (isBadPatchError(error)) {
      return dText('bad_patch_title', 'AI patch rejected as wrong - re-analyze for a better patch');
    }
    if (isInsufficientContextError(error)) {
      return String(error.analysis_reason_display || '').trim()
        || tenantSafeNoPatchCopy(error.no_patch_code)
        || dText('insufficient_context_title', 'Analysis finished but could not gather enough source context to propose a patch. When Patcherly lists the needed files, use Provide materials to paste them and continue.');
    }
    if (isFinalNotPatchableError(error)) {
      var reason = String(error.analysis_reason_display || '').trim()
        || tenantSafeNoPatchCopy(error.no_patch_code)
        || dText('not_patchable_title', 'Analysis finished without a draft patch.');
      return __('Not patchable', 'patcherly') + '. ' + reason;
    }
    return noFixStatusMessage(error);
  }
  /** Why there is no fix, by status (same copy as the dashboard); "Analyze" only when never analyzed. */
  function noFixStatusMessage(error) {
    var st = String(error.status || '').trim() || 'pending';
    var withMaterials = Number(error.materials_followup_runs) > 0;
    switch (st) {
      case 'pending':
        return withMaterials ? __('Analysis will run again with the materials you provided.', 'patcherly')
          : __('No AI fix is available yet. Analyze this error with AI to generate a suggested fix and diff.', 'patcherly');
      case 'pending_analysis':
        return withMaterials
          ? __('Analysis is running again with the materials you provided. The suggested fix appears here when it finishes.', 'patcherly')
          : __('Analysis is in progress. The suggested fix and diff appear here when it finishes.', 'patcherly');
      case 'analysis_failed': {
        if (error.analysis_retry_scheduled) return __('Analysis failed and is retrying automatically. The suggested fix appears here if a retry succeeds.', 'patcherly');
        var reason = String(error.analysis_reason_display || '').trim();
        return __('Analysis couldn\u2019t finish', 'patcherly') + (reason ? ': ' + reason : '.') + ' ' + __('Retry analysis to try again.', 'patcherly');
      }
      case 'rolling_back':
      case 'rolled_back':
      case 'rollback_failed':
        return __('The patch was rolled back, so there is no fix to show. The error timeline on your dashboard has the details.', 'patcherly');
      case 'failed':
        return __('Applying the patch failed and its draft is no longer available. The error timeline on your dashboard has the details.', 'patcherly');
      case 'ignored':
      case 'excluded':
        return __('This error was hidden or excluded, so no fix was drafted.', 'patcherly');
      default:
        return __('No AI fix is stored for this error. The error timeline on your dashboard shows what happened.', 'patcherly');
    }
  }
  /**
   * Re-analyze / Retry analysis - hide for Not patchable and all source drift;
   * keep for analysis_failed, Bad patch, and rare bare analyzed without no_patch_code.
   */
  function canShowReAnalyzeAction(error) {
    error = error || {};
    if (error.suspicious) return false;
    if (isSourceChangedError(error)) return false;
    var st = (error.status || '').trim();
    if (st === 'analysis_failed') return true;
    if (st === 'analyzed') return !isNotPatchableError(error);
    return false;
  }
  function reAnalyzeActionTitle(error) {
    return ((error && error.status) || '').trim() === 'analyzed' ? __('Re-analyze', 'patcherly') : __('Retry analysis', 'patcherly');
  }
  function canShowIgnoreAction(status) {
    var st = (status || '').trim();
    if (!st || st === 'ignored') return false;
    return !!IGNORE_USER_ALLOWED_STATUSES[st];
  }
  function getRejectPatchActionLabel(_status) {
    return __('Reject patch', 'patcherly');
  }
  function getMarkFixedActionLabel() {
    return __('Mark as manually patched', 'patcherly');
  }
  function errorHasAnalysisArtifact(error) {
    if (!error || typeof error !== 'object') return false;
    if (String(error.analyzed_at || '').trim()) return true;
    var conf = normalizeConfidence(error.confidence);
    if (conf != null) return true;
    if (String(error.fix_path || '').trim()) return true;
    return false;
  }
  function canShowFixPreviewForError(error) {
    var st = (error && error.status ? String(error.status) : 'pending').trim();
    if (!errorMayHaveAnalysisRecord(st)) return false;
    if ((st === 'analysis_failed' || st === 'dismissed') && !errorHasAnalysisArtifact(error)) {
      return false;
    }
    return true;
  }
  function canShowFixPreviewAction(status) {
    var st = (status != null ? String(status) : 'pending').trim();
    if (st === 'analysis_failed' || st === 'dismissed') return false;
    return errorMayHaveAnalysisRecord(st);
  }
  function isApplyDispatchFailed(error) {
    return (error.status || '').trim() === 'approved' && error.apply_dispatch_ok === false;
  }
  function isEdgeRescueDispatchError(error) {
    error = error || {};
    if (error.target_edge_rescue_blocked === true) return true;
    var err = String(error.apply_dispatch_error || '').toLowerCase();
    return err.indexOf('cloudflare') >= 0 || err.indexOf('edge protection') >= 0 || err.indexOf('bot fight') >= 0;
  }
  function isWordpressRescueDispatchFailure(error) {
    error = error || {};
    var channel = String(error.apply_dispatch_channel || '').trim();
    if (channel === 'agent_poll') return false;
    if (channel === 'rescue') return true;
    return isEdgeRescueDispatchError(error);
  }
  function edgeRescueBlockedSummary() {
    return __('Your website security (Cloudflare) blocked Patcherly from applying the patch automatically.', 'patcherly');
  }
  function formatApplyDispatchFailureMessage(error) {
    error = error || {};
    if (localCacheApplyFallbackHint(error)) {
      return edgeRescueBlockedSummary() + ' ' + __('Click Retry Patch on this page.', 'patcherly');
    }
    var err = String(error.apply_dispatch_error || '').trim();
    return err || __('We could not reach your site to apply the patch. Try Retry Patch or check that your connector is running.', 'patcherly');
  }
  function edgeRescueNoticeForError(error) {
    if (!error) return null;
    if (!localCacheApplyFallbackHint(error)) return null;
    return formatApplyDispatchFailureMessage(error);
  }
  function edgeRescueNoticeFromErrors(items) {
    if (!items || !items.length) return null;
    for (var i = 0; i < items.length; i++) {
      var notice = edgeRescueNoticeForError(items[i]);
      if (notice) return notice;
    }
    return null;
  }
  var EDGE_RESCUE_TOAST_DURATION_MS = 0;
  var LOCAL_CACHE_STATUS_REFRESH_HINT =
    __('The fix was applied on this site. Error status will refresh in a few moments.', 'patcherly');
  function localCacheApplyFallbackHint(error) {
    error = error || {};
    if (!isApplyDispatchFailed(error)) return null;
    if (!isWordpressRescueDispatchFailure(error)) return null;
    if (!isEdgeRescueDispatchError(error)) return null;
    if (error.fix_cached_on_connector) {
      return __('Click Retry Patch to apply the patch saved on this site.', 'patcherly');
    }
    return __('Click Retry Patch - the connector will fetch the patch from Patcherly and apply it on this site automatically.', 'patcherly');
  }
  function isApplyStalled(error) {
    return (error.status || '').trim() === 'approved' && Boolean(error.apply_stalled_at);
  }
  /** Parity with dashboard APPLY_WAIT_RETRY_MS - 5 minutes after successful dispatch. */
  var APPLY_WAIT_RETRY_MS = 5 * 60 * 1000;
  function _parseIsoMs(iso) {
    if (!iso) return null;
    var ms = Date.parse(String(iso));
    return isFinite(ms) ? ms : null;
  }
  function isApplyWaitingTooLong(error, nowMs) {
    error = error || {};
    var st = (error.status || '').trim();
    if (st !== 'approved' || error.apply_dispatch_ok !== true) return false;
    var ref = _parseIsoMs(error.apply_dispatch_at);
    if (ref === null) ref = _parseIsoMs(error.approved_at);
    if (ref === null) return false;
    var now = typeof nowMs === 'number' ? nowMs : Date.now();
    return now - ref >= APPLY_WAIT_RETRY_MS;
  }
  function isPatchFullyVerified(error) {
    return (error.status || '').trim() === 'fixed';
  }
  function shouldHideApplyRetryActions(error) {
    error = error || {};
    if (isPatchFullyVerified(error)) return true;
    var st = (error.status || '').trim();
    var hasApplyEvidence = Boolean(error.executed_at) && Boolean(String(error.backup_path || '').trim());
    if (!hasApplyEvidence) return false;
    return st === 'failed' || st === 'approved' || st === 'applying';
  }
  var DELETE_BLOCKED_APPLY_WORKFLOW_STATUSES = {
    applying: true,
    rolling_back: true,
    rolled_back: true,
    rollback_failed: true
  };
  function canDeleteError(error) {
    error = error || {};
    var st = (error.status || '').trim();
    if (st === 'fixed') return false;
    if (error.executed_at) return false;
    if (DELETE_BLOCKED_APPLY_WORKFLOW_STATUSES[st]) return false;
    return true;
  }
  function errorDeleteBlockedReason(error) {
    error = error || {};
    var st = (error.status || '').trim();
    if (st === 'fixed') {
      return __('Cannot delete a successfully patched error. Use Hide Error & Ignore instead.', 'patcherly');
    }
    if (error.executed_at) {
      return __('Cannot delete an error after a patch apply attempt. Use Hide Error & Ignore instead.', 'patcherly');
    }
    if (DELETE_BLOCKED_APPLY_WORKFLOW_STATUSES[st]) {
      return __('Cannot delete while apply or rollback is in progress.', 'patcherly');
    }
    return null;
  }
  var MARK_FIXED_MANUAL_STATUSES = {
    analyzed: true,
    awaiting_approval: true,
    manual_review_required: true,
    approved: true,
    applying: true,
    failed: true,
    rolled_back: true,
    rollback_failed: true
  };
  function canMarkFixedManually(error) {
    error = error || {};
    var st = (error.status || '').trim();
    if (!MARK_FIXED_MANUAL_STATUSES[st]) return false;
    return !isPatchFullyVerified(error);
  }
  function showWaitingForConnector(error) {
    error = error || {};
    var st = (error.status || '').trim();
    if (st !== 'approved') return false;
    if (shouldHideApplyRetryActions(error)) return false;
    if (canRetryApply(error)) return false;
    return true;
  }
  function canRetryApply(error) {
    error = error || {};
    if (shouldHideApplyRetryActions(error)) return false;
    var st = (error.status || '').trim();
    if (st === 'approved') {
      return isApplyDispatchFailed(error) || isApplyStalled(error) || isApplyWaitingTooLong(error);
    }
    if (st === 'failed') {
      return errorMayHaveAnalysisRecord(st)
        && Boolean((error.fix_path || '').trim() || error.approved_at);
    }
    return false;
  }
  /** Rollback only when a pre-apply backup exists (patch was actually applied). */
  function canRollbackFix(error) {
    error = error || {};
    var st = (error.status || '').trim();
    var hasBackup = Boolean(String(error.backup_path || '').trim());
    if (!hasBackup) {
      return false;
    }
    return st === 'fixed' || st === 'failed' || st === 'rollback_failed';
  }
  function retryApplyActionTitle(error) {
    if (isApplyDispatchFailed(error)) {
      if (localCacheApplyFallbackHint(error)) {
        return __('Retry Patch - blocked by site security. Apply from WordPress.', 'patcherly');
      }
      var err = String(error.apply_dispatch_error || '').trim();
      /* translators: %s: reason the patch could not be sent */
      return err ? sprintf(__('Retry Patch - %s', 'patcherly'), err) : __('Retry Patch - dispatch failed', 'patcherly');
    }
    if (isApplyStalled(error)) {
      return __('Retry Patch - apply stalled waiting for connector', 'patcherly');
    }
    if (isApplyWaitingTooLong(error)) {
      return __('Retry Patch - connector has not applied yet', 'patcherly');
    }
    return __('Retry Patch', 'patcherly');
  }
  function formatApproveDispatchFeedback(error) {
    error = error || {};
    if (error.status === 'manual_review_required') {
      return {
        level: 'warning',
        /* translators: %s: safety warning about the patch */
        message: sprintf(__('Not applied yet. %s. Check the change, then approve it again to apply it.', 'patcherly'),
          error.safety_warning || __('This fix needs a closer look', 'patcherly'))
      };
    }
    if (error.apply_dispatch_ok === false) {
      if (String(error.apply_dispatch_channel || '').trim() === 'github_pr') {
        var prErr = String(error.apply_dispatch_error || '').trim();
        return {
          level: 'warning',
          message: prErr
            /* translators: %s: error message */
            ? sprintf(__('Patch approved, but opening the GitHub PR failed: %s', 'patcherly'), prErr)
            : __('Patch approved, but opening the GitHub PR failed - use Retry Patch.', 'patcherly')
        };
      }
      if (localCacheApplyFallbackHint(error)) {
        return {
          level: 'info',
          /* translators: %s: why the patch was not applied and what to do */
          message: sprintf(__('Patch approved - %s', 'patcherly'), formatApplyDispatchFailureMessage(error))
        };
      }
      var dispatchErr = String(error.apply_dispatch_error || '').trim();
      var base = dispatchErr
        /* translators: %s: error message */
        ? sprintf(__('Patch approved, but we could not apply automatically: %s', 'patcherly'), dispatchErr)
        : __('Patch approved, but we could not apply automatically - use Retry Patch.', 'patcherly');
      return { level: 'warning', message: base };
    }
    if (error.apply_dispatch_ok === true) {
      var channel = String(error.apply_dispatch_channel || '').trim();
      if (channel === 'github_pr') {
        var prNum = error.github_pr_number;
        return {
          level: 'success',
          message: prNum
            /* translators: %s: pull request number */
            ? sprintf(__('Patch approved - GitHub PR #%s opened. Merge it to finish.', 'patcherly'), prNum)
            : __('Patch approved - GitHub pull request opened. Merge it to finish.', 'patcherly')
        };
      }
      if (channel === 'rescue') {
        return { level: 'success', message: __('Patch approved - apply dispatched via rescue.', 'patcherly') };
      }
      if (channel === 'agent_poll') {
        return {
          level: 'success',
          message: __('Patch approved - the connector will apply on its next poll.', 'patcherly')
        };
      }
      return { level: 'success', message: __('Patch approved - apply dispatched.', 'patcherly') };
    }
    return { level: 'success', message: __('Patch approved.', 'patcherly') };
  }

  function formatRetryDispatchFeedback(error) {
    error = error || {};
    if (error.apply_dispatch_ok === false) {
      if (String(error.apply_dispatch_channel || '').trim() === 'github_pr') {
        var rerr = String(error.apply_dispatch_error || '').trim();
        return {
          level: 'warning',
          message: rerr
            /* translators: %s: error message */
            ? sprintf(__('Retry Patch failed to open the GitHub PR: %s', 'patcherly'), rerr)
            : __('Retry Patch failed to open the GitHub PR.', 'patcherly')
        };
      }
      if (localCacheApplyFallbackHint(error)) {
        return { level: 'info', message: formatApplyDispatchFailureMessage(error) };
      }
      var derr = String(error.apply_dispatch_error || '').trim();
      return {
        level: 'warning',
        message: derr
          /* translators: %s: error message */
          ? sprintf(__('Retry Patch failed to dispatch: %s', 'patcherly'), derr)
          : __('Retry Patch failed to dispatch.', 'patcherly')
      };
    }
    if (String(error.apply_dispatch_channel || '').trim() === 'github_pr') {
      var n = error.github_pr_number;
      return {
        level: 'success',
        message: n
          /* translators: %s: pull request number */
          ? sprintf(__('GitHub PR #%s updated - merge it to finish.', 'patcherly'), n)
          : __('GitHub pull request updated - merge it to finish.', 'patcherly')
      };
    }
    return { level: 'success', message: __('Apply re-dispatched - waiting for the connector.', 'patcherly') };
  }

  global.PatcherlyFormat = {
    formatStatusLabel: formatStatusLabel,
    formatStatusTooltip: formatStatusTooltip,
    isAwaitingPrMerge: isAwaitingPrMerge,
    statusBadgeKind: statusBadgeKind,
    statusBadgeHtml: statusBadgeHtml,
    resolveApprovedApplyPhase: resolveApprovedApplyPhase,
    isInFlightErrorStatus: isInFlightErrorStatus,
    hasInFlightError: hasInFlightError,
    needsActivePolling: needsActivePolling,
    APPLY_WAIT_RETRY_MS: APPLY_WAIT_RETRY_MS,
    isApplyWaitingTooLong: isApplyWaitingTooLong,
    canRetryApply: canRetryApply,
    canMarkFixedManually: canMarkFixedManually,
    showWaitingForConnector: showWaitingForConnector,
    shouldHideApplyRetryActions: shouldHideApplyRetryActions,
    isPatchFullyVerified: isPatchFullyVerified,
    canDeleteError: canDeleteError,
    errorDeleteBlockedReason: errorDeleteBlockedReason,
    canRollbackFix: canRollbackFix,
    retryApplyActionTitle: retryApplyActionTitle,
    formatApproveDispatchFeedback: formatApproveDispatchFeedback,
    formatRetryDispatchFeedback: formatRetryDispatchFeedback,
    localCacheApplyFallbackHint: localCacheApplyFallbackHint,
    localCacheStatusRefreshHint: function () { return LOCAL_CACHE_STATUS_REFRESH_HINT; },
    formatApplyDispatchFailureMessage: formatApplyDispatchFailureMessage,
    edgeRescueNoticeForError: edgeRescueNoticeForError,
    edgeRescueNoticeFromErrors: edgeRescueNoticeFromErrors,
    EDGE_RESCUE_TOAST_DURATION_MS: EDGE_RESCUE_TOAST_DURATION_MS,
    isEdgeRescueDispatchError: isEdgeRescueDispatchError,
    errorMayHaveAnalysisRecord: errorMayHaveAnalysisRecord,
    errorHasAnalysisArtifact: errorHasAnalysisArtifact,
    canShowFixPreviewForError: canShowFixPreviewForError,
    canShowFixPreviewAction: canShowFixPreviewAction,
    canShowRejectPatchAction: canShowRejectPatchAction,
    canShowApproveFixAction: canShowApproveFixAction,
    isNotPatchableError: isNotPatchableError,
    isInsufficientContextError: isInsufficientContextError,
    isFinalNotPatchableError: isFinalNotPatchableError,
    hasConcludedNoDraftDisposition: hasConcludedNoDraftDisposition,
    tenantSafeNoPatchCopy: tenantSafeNoPatchCopy,
    fixPreviewEmptyStateMessage: fixPreviewEmptyStateMessage,
    isPatchNotNeededError: isPatchNotNeededError,
    isBadPatchError: isBadPatchError,
    isSourceChangedError: isSourceChangedError,
    isStalePatchError: isStalePatchError,
    isManuallyFixedError: isManuallyFixedError,
    patchNotNeededBadgeHtml: patchNotNeededBadgeHtml,
    badPatchBadgeHtml: badPatchBadgeHtml,
    sourceChangedBadgeHtml: sourceChangedBadgeHtml,
    manuallyFixedBadgeHtml: manuallyFixedBadgeHtml,
    errorRowTintClass: errorRowTintClass,
    canShowReAnalyzeAction: canShowReAnalyzeAction,
    reAnalyzeActionTitle: reAnalyzeActionTitle,
    canShowIgnoreAction: canShowIgnoreAction,
    getRejectPatchActionLabel: getRejectPatchActionLabel,
    getMarkFixedActionLabel: getMarkFixedActionLabel,
    isPatchReadyStatus: isPatchReadyStatus,
    analysisRetryingBadgeLabel: analysisRetryingBadgeLabel,
    analysisRetryOverdueHint: analysisRetryOverdueHint,
    excludedPathRuleLine: excludedPathRuleLine,
    causeClassBadgeHtml: causeClassBadgeHtml,
    notPatchableBadgeHtml: notPatchableBadgeHtml,
    errorPreviewText: errorPreviewText,
    errorFullText: errorFullText,
    iconHtml: iconHtml,
    iconButtonHtml: iconButtonHtml,
    tableSkeletonRowsHtml: tableSkeletonRowsHtml,
    actionsLegendHtml: actionsLegendHtml,
    statusLegendHtml: statusLegendHtml,
    bindLegendButton: bindLegendButton,
    formatDateTimeIso: formatDateTimeIso,
    normalizeConfidence: normalizeConfidence,
    formatConfidencePercent: formatConfidencePercent,
    confidenceTone: confidenceTone,
    DEFAULT_FIX_MIN_CONFIDENCE: DEFAULT_FIX_MIN_CONFIDENCE,
    STATUS_LABELS: STATUS_LABELS,
    STATUS_TOOLTIPS: STATUS_TOOLTIPS,
    STATUS_KIND: STATUS_KIND
  };
})(window);
