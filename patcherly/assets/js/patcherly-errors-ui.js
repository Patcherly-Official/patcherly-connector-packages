/**
 * Patcherly Errors list UI, shared by the Errors page (assets/js/patcherly-errors.js)
 * and the Demo page (demo/assets/js/patcherly-demo.js) so both render the same rows,
 * actions, side panel, dialogs and toasts. Mirrors the dashboard v2 Errors page
 * (dashboard-next errors/page.tsx: status tabs, one next-step button per row, error panel).
 *
 * No network calls here: callers pass rows in and run the actions themselves.
 * Depends on patcherly-format.js (window.PatcherlyFormat) for statuses, badges and rules.
 */
(function (global) {
  'use strict';

  function F() { return global.PatcherlyFormat || {}; }
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  var __ = wp.i18n.__;

  /** Localized copy (PATCHERLY_FORMAT.errorsUi, then disposition) with an English fallback. */
  function t(key, fallback) {
    var cfg = global.PATCHERLY_FORMAT || {};
    var ui = cfg.errorsUi || {};
    var d = cfg.disposition || {};
    var v = ui[key] != null ? ui[key] : d[key];
    return (v != null && String(v).trim()) ? String(v) : fallback;
  }
  function icon(name) {
    var f = F();
    return f.iconHtml ? f.iconHtml(name) : '';
  }

  // ── Status tabs (dashboard lib/errors/errorStatus.ts ErrorStatusGroup) ──
  var STATUS_GROUPS = ['needs', 'resolved', 'ignored', 'all'];
  var RESOLVED_STATUSES = { fixed: 1, dismissed: 1, manual: 1 };
  var IGNORED_STATUSES = { ignored: 1, excluded: 1 };

  function groupLabel(group) {
    return t('group_' + group, group);
  }
  /** Group of one row's status (legacy dismissed/manual count as resolved). */
  function statusGroup(status) {
    var s = String(status || 'pending').trim();
    if (RESOLVED_STATUSES[s]) return 'resolved';
    if (IGNORED_STATUSES[s]) return 'ignored';
    return 'needs';
  }
  /** Status filter values for a tab, from the statuses the Status filter offers. */
  function groupStatuses(group, statuses) {
    return group === 'all'
      ? statuses.slice()
      : statuses.filter(function (s) { return statusGroup(s) === group; });
  }

  // ── Row display (dashboard lib/errors/errorDisplay.ts) ──
  /** Exception class from the message (TypeError...) or the humanized error_type. */
  function kindLabel(it) {
    it = it || {};
    var msg = String(it.message || it.log_line || '');
    var m = msg.match(/\b([A-Z]\w*(?:Error|Exception))\b/);
    if (m) return m[1];
    var type = String(it.error_type || '').trim();
    if (!type) return t('kind_error', 'Error');
    if (type.toLowerCase() === 'fatal') return t('kind_fatal', 'Fatal error');
    return type.charAt(0).toUpperCase() + type.slice(1).replace(/_/g, ' ');
  }
  function filePath(it) {
    it = it || {};
    return String(it.source_file_path || it.fix_path || it.excluded_path || it.file || '');
  }
  /** Last two path segments plus `:line` (e.g. `app/Logic.php:8`). */
  function shortFileRef(it) {
    var path = filePath(it);
    if (!path) return '';
    var short = path.split('/').filter(Boolean).slice(-2).join('/');
    return it.line ? short + ':' + it.line : short;
  }
  function severityKind(sev) {
    var s = String(sev || '').trim().toLowerCase();
    return (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') ? s : 'neutral';
  }
  function severityLabel(sev) {
    var raw = String(sev || '').trim();
    return raw && t('severity_' + severityKind(raw), raw);
  }
  function severityDotHtml(sev) {
    var label = severityLabel(sev) || t('severity_unknown', 'Unknown');
    return '<span class="patcherly-sev-dot patcherly-sev-dot--' + severityKind(sev) + '" title="'
      + esc(label + ' ' + t('severity_suffix', 'severity')) + '"></span>';
  }
  function occurrences(it) {
    var n = Number(it && it.occurrences_count);
    return isFinite(n) && n > 0 ? n : 1;
  }
  function eventsLabel(n) {
    return '×' + n + ' ' + (n === 1 ? t('event', 'event') : t('events', 'events'));
  }
  function language(it) {
    return String((it && (it.code_language || it.language)) || '');
  }

  /** Status badge plus the sub-badges (suspicious, disposition, cause, retrying). */
  function statusCellHtml(it) {
    var f = F();
    var st = (it && it.status) || 'pending';
    var badge = f.statusBadgeHtml ? f.statusBadgeHtml(st, it) : esc(st);
    var subs = [];
    if (it && it.suspicious) {
      subs.push('<span class="patcherly-status-badge patcherly-status-badge--err" title="'
        + esc(it.safety_warning || t('suspicious_title', 'Quarantined - prompt-injection markers detected; patch must not be applied'))
        + '">' + esc(t('suspicious', 'Suspicious')) + '</span>');
    }
    ['notPatchableBadgeHtml', 'causeClassBadgeHtml', 'patchNotNeededBadgeHtml', 'badPatchBadgeHtml',
      'sourceChangedBadgeHtml', 'manuallyFixedBadgeHtml'].forEach(function (fn) {
      var html = f[fn] ? f[fn](it) : '';
      if (html) subs.push(html);
    });
    var retry = f.analysisRetryingBadgeLabel ? f.analysisRetryingBadgeLabel(it) : '';
    if (retry) {
      var tip = String((it && it.analysis_reason_display) || '').trim();
      subs.push('<span class="patcherly-status-badge patcherly-status-badge--info"' + (tip ? ' title="' + esc(tip) + '"' : '') + '>' + esc(retry) + '</span>');
    }
    return '<span class="patcherly-status-stack">' + badge
      + (subs.length ? '<span class="patcherly-status-sub">' + subs.join('') + '</span>' : '')
      + '</span>';
  }

  // ── Actions (dashboard renderPrimaryRowAction + renderDetailActions) ──
  /** ctx: { quotaExhausted, quotaLifetime } (Overview sets window.PatcherlyFixesQuota*). */
  function defaultCtx() {
    return {
      quotaExhausted: !!global.PatcherlyFixesQuotaExhausted,
      quotaLifetime: !!global.PatcherlyFixesQuotaLifetime
    };
  }
  function quotaTitle(ctx) {
    return ctx.quotaLifetime
      ? t('quota_lifetime', 'Complimentary AI fix used - upgrade on the Patcherly dashboard')
      : t('quota_reached', 'Analysis quota reached');
  }
  function act(name, label, variant, iconName, opts) {
    opts = opts || {};
    return { act: name, label: label, variant: variant, icon: iconName, disabled: !!opts.disabled, title: opts.title || '' };
  }

  /** The one next-step button a row shows (null when the row has none). */
  function primaryAction(it, ctx) {
    var f = F();
    ctx = ctx || defaultCtx();
    var st = (it && it.status) || 'pending';
    var q = !!ctx.quotaExhausted;
    if (f.canRetryApply && f.canRetryApply(it)) {
      return act('retry_apply', t('act_retry_apply', 'Retry Patch'), 'success', 'shield',
        { disabled: q, title: q ? quotaTitle(ctx) : (f.retryApplyActionTitle ? f.retryApplyActionTitle(it) : '') });
    }
    if (f.canRollbackFix && f.canRollbackFix(it)) {
      return act('rollback', t('act_rollback', 'Rollback patch'), 'warning', 'rotateCcw');
    }
    if (f.isPatchReadyStatus && f.isPatchReadyStatus(st) && !it.suspicious
      && f.canShowFixPreviewForError && f.canShowFixPreviewForError(it)) {
      return act('preview_fix', t('act_preview', 'Preview patch'), 'success', 'eye');
    }
    if (f.canShowReAnalyzeAction && f.canShowReAnalyzeAction(it)) {
      var blocked = q && !(f.isBadPatchError && f.isBadPatchError(it));
      return act('retry_analysis', f.reAnalyzeActionTitle ? f.reAnalyzeActionTitle(it) : t('act_retry_analysis', 'Retry analysis'),
        'ai', 'brain', { disabled: blocked, title: blocked ? quotaTitle(ctx) : '' });
    }
    if (st === 'pending' && !it.suspicious) {
      return act('analyze', t('act_analyze', 'Analyze with AI'), 'ai', 'brain', { disabled: q, title: q ? quotaTitle(ctx) : '' });
    }
    if (st === 'ignored') {
      return act('restore', t('act_unignore', 'Unignore'), 'ghost', 'x');
    }
    return null;
  }

  /** Running state shown instead of a button (analysis, apply, rollback). */
  function busyState(it) {
    var f = F();
    var st = (it && it.status) || '';
    if (st === 'pending_analysis') {
      var retry = f.analysisRetryingBadgeLabel ? f.analysisRetryingBadgeLabel(it) : '';
      var overdue = f.analysisRetryOverdueHint ? f.analysisRetryOverdueHint(it) : '';
      return { label: retry ? t('busy_retrying', 'Retrying') : t('busy_analyzing', 'Analyzing'), title: overdue || retry || t('busy_analyzing', 'Analyzing'), tone: 'ai', icon: 'loader' };
    }
    if (st === 'applying') {
      var pr = f.isAwaitingPrMerge && f.isAwaitingPrMerge(it);
      return { label: pr ? t('busy_pr', 'Awaiting PR merge') : t('busy_applying', 'Applying'), title: '', tone: 'success', icon: 'loader' };
    }
    if (st === 'rolling_back') {
      return { label: t('busy_rolling_back', 'Rolling back'), title: '', tone: 'warning', icon: 'loader' };
    }
    if (f.showWaitingForConnector && f.showWaitingForConnector(it)) {
      return { label: t('busy_waiting', 'Waiting'), title: t('busy_waiting_title', 'Waiting for the connector to fetch and apply the fix'), tone: 'success', icon: 'clock' };
    }
    return null;
  }

  /** Error panel footer: every action this error allows, the primary one included. */
  function panelActions(it, ctx) {
    var f = F();
    ctx = ctx || defaultCtx();
    var st = (it && it.status) || 'pending';
    var q = !!ctx.quotaExhausted;
    var left = [];
    var right = [];
    if (f.canRetryApply && f.canRetryApply(it)) {
      left.push(act('retry_apply', t('act_retry_apply', 'Retry Patch'), 'success', 'shield', { disabled: q, title: q ? quotaTitle(ctx) : '' }));
    }
    if (f.canShowApproveFixAction && f.canShowApproveFixAction(it)) {
      left.push(act('approve_fix', t('act_apply', 'Apply patch'), 'primary', 'check', { disabled: q, title: q ? quotaTitle(ctx) : '' }));
    }
    if (f.canShowRejectPatchAction && f.canShowRejectPatchAction(st) && !it.suspicious) {
      left.push(act('reject_patch', f.getRejectPatchActionLabel ? f.getRejectPatchActionLabel(st) : t('act_reject', 'Reject patch'), 'danger', 'x'));
    }
    if (f.canMarkFixedManually && f.canMarkFixedManually(it)) {
      left.push(act('mark_fixed', f.getMarkFixedActionLabel ? f.getMarkFixedActionLabel() : t('act_mark_fixed', 'Mark as manually patched'), 'warning', 'hand'));
    }
    var primary = primaryAction(it, ctx);
    if (primary && primary.act !== 'preview_fix' && !left.some(function (a) { return a.act === primary.act; })) {
      left.push(primary);
    }
    if ((st === 'pending' || st === 'pending_analysis') && f.canShowIgnoreAction && f.canShowIgnoreAction(st)) {
      right.push(act('ignore', t('act_ignore_error', 'Ignore error'), 'ghost', 'x', { title: t('act_ignore', 'Hide Error & Ignore') }));
    }
    if (f.canDeleteError && f.canDeleteError(it)) {
      right.push(act('delete', t('act_delete_error', 'Delete error'), 'danger', 'trash'));
    }
    return { left: left, right: right };
  }

  function buttonHtml(a, extraClass) {
    var cls = 'patcherly-btn patcherly-btn--sm patcherly-btn--' + a.variant + (extraClass ? ' ' + extraClass : '');
    return '<button type="button" class="' + cls + '" data-act="' + esc(a.act) + '"'
      + (a.title ? ' title="' + esc(a.title) + '"' : '')
      + (a.disabled ? ' disabled aria-disabled="true"' : '') + '>'
      + (a.icon ? icon(a.icon) : '') + '<span>' + esc(a.label) + '</span></button>';
  }
  function busyHtml(b) {
    return '<span class="patcherly-row-busy patcherly-row-busy--' + b.tone + (b.icon === 'clock' ? ' is-waiting' : '') + '"'
      + (b.title ? ' title="' + esc(b.title) + '"' : '') + '>' + icon(b.icon) + esc(b.label) + '</span>';
  }

  /** Row action cell: hover icons (ignore, delete) and the one next step. */
  function rowActionsHtml(it, ctx) {
    var f = F();
    var st = (it && it.status) || 'pending';
    var html = '';
    if (st !== 'ignored' && f.canShowIgnoreAction && f.canShowIgnoreAction(st)) {
      html += f.iconButtonHtml({ act: 'ignore', title: t('act_ignore', 'Hide Error & Ignore'), icon: 'x', variant: 'muted' });
    }
    if (f.canDeleteError && f.canDeleteError(it)) {
      html += f.iconButtonHtml({ act: 'delete', title: t('act_delete', 'Delete'), icon: 'trash', variant: 'muted' });
    }
    var busy = busyState(it);
    var primary = busy ? null : primaryAction(it, ctx);
    if (busy) html += busyHtml(busy);
    else if (primary) html += buttonHtml(primary, 'patcherly-row-next');
    return '<span class="patcherly-row-actions__inner">' + html + '</span>';
  }

  // ── Columns (dashboard v2 Errors defaults, minus Site/Workspace) ──
  var COLUMNS = [
    { id: 'message', key: 'col_error', label: __('Error', 'patcherly'), required: true },
    { id: 'language', key: 'col_language', label: __('Language', 'patcherly') },
    { id: 'last_seen', key: 'col_last_seen', label: __('Last seen', 'patcherly') },
    { id: 'created', key: 'col_detected', label: __('Detected', 'patcherly') },
    { id: 'status', key: 'col_status', label: __('Status', 'patcherly') },
    { id: 'actions', key: 'col_action', label: __('Action', 'patcherly'), required: true }
  ];
  var COLUMNS_DEFAULT = ['message', 'last_seen', 'status', 'actions'];

  /**
   * Column visibility with a Columns menu. opts: { storage, key, prefix } where prefix is the
   * page id prefix (`patcherly-errors` / `patcherly-demo`) and storage is localStorage or
   * sessionStorage (Demo stays per tab).
   */
  function columns(opts) {
    var visible = COLUMNS_DEFAULT.slice();
    try {
      var raw = opts.storage && opts.storage.getItem(opts.key);
      var arr = raw ? JSON.parse(raw) : null;
      if (Array.isArray(arr)) {
        visible = COLUMNS.filter(function (c) { return c.required || arr.indexOf(c.id) !== -1; }).map(function (c) { return c.id; });
      }
    } catch (_) { /* defaults */ }
    function save() {
      try { opts.storage.setItem(opts.key, JSON.stringify(visible)); } catch (_) { /* private mode */ }
    }
    function isVisible(id) { return visible.indexOf(id) !== -1; }
    function apply(root) {
      var nodes = (root || document).querySelectorAll('[data-col]');
      for (var i = 0; i < nodes.length; i++) {
        nodes[i].hidden = !isVisible(nodes[i].getAttribute('data-col'));
      }
    }
    function bindMenu(onChange) {
      var p = opts.prefix;
      var wrap = document.getElementById(p + '-columns-wrap');
      var toggle = document.getElementById(p + '-columns-toggle');
      var menu = document.getElementById(p + '-columns-menu');
      if (!wrap || !toggle || !menu) return;
      var html = '';
      COLUMNS.forEach(function (c) {
        if (c.required) return;
        html += '<label class="patcherly-columns-menu__item"><input type="checkbox" data-col-toggle="' + esc(c.id) + '"'
          + (isVisible(c.id) ? ' checked' : '') + ' /> ' + esc(t(c.key, c.label)) + '</label>';
      });
      html += '<div class="patcherly-columns-menu__sep"></div><div class="patcherly-columns-menu__actions">'
        + '<button type="button" class="button-link" data-cols-act="all">' + esc(t('cols_show_all', 'Show all')) + '</button>'
        + '<button type="button" class="button-link" data-cols-act="reset">' + esc(t('cols_reset', 'Reset')) + '</button></div>';
      menu.innerHTML = html;
      function setOpen(open) {
        menu.hidden = !open;
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      }
      function changed() {
        save();
        menu.querySelectorAll('input[data-col-toggle]').forEach(function (cb) {
          cb.checked = isVisible(cb.getAttribute('data-col-toggle'));
        });
        if (onChange) onChange();
      }
      toggle.addEventListener('click', function (e) { e.preventDefault(); setOpen(menu.hidden); });
      menu.addEventListener('change', function (e) {
        var cb = e.target;
        if (!cb || !cb.matches || !cb.matches('input[data-col-toggle]')) return;
        var id = cb.getAttribute('data-col-toggle');
        visible = COLUMNS.filter(function (c) {
          return c.id === id ? cb.checked : isVisible(c.id);
        }).map(function (c) { return c.id; });
        changed();
      });
      menu.addEventListener('click', function (e) {
        var b = e.target && e.target.closest ? e.target.closest('[data-cols-act]') : null;
        if (!b) return;
        visible = b.getAttribute('data-cols-act') === 'all'
          ? COLUMNS.map(function (c) { return c.id; })
          : COLUMNS_DEFAULT.slice();
        changed();
      });
      document.addEventListener('click', function (e) {
        if (!menu.hidden && !wrap.contains(e.target)) setOpen(false);
      });
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && !menu.hidden) { setOpen(false); toggle.focus(); }
      });
    }
    return { isVisible: isVisible, apply: apply, bindMenu: bindMenu };
  }

  /**
   * One list row. opts: { ctx, fmtDate(value), isVisible(colId) }.
   * Every action control carries data-act; the row carries data-id.
   */
  function rowHtml(it, opts) {
    var f = F();
    var id = String(it.id || '');
    var tint = f.errorRowTintClass ? f.errorRowTintClass(it) : '';
    var preview = f.errorPreviewText ? f.errorPreviewText(it) : (it.message || it.log_line || '');
    var ref = shortFileRef(it);
    var lang = language(it);
    var n = occurrences(it);
    var meta = (ref ? '<span class="patcherly-mono">' + esc(ref) + '</span><span aria-hidden="true">·</span>' : '')
      + '<span>' + esc(eventsLabel(n)) + '</span>'
      + (lang && !opts.isVisible('language') ? '<span aria-hidden="true">·</span><span>' + esc(lang) + '</span>' : '');
    return '<tr data-id="' + esc(id) + '" class="patcherly-err-row' + (tint ? ' ' + esc(tint) : '') + '">'
      + '<td class="patcherly-col-cb"><input type="checkbox" class="patcherly-row-cb" aria-label="' + esc(t('select_error', 'Select error')) + '" /></td>'
      + '<td data-col="message" class="patcherly-err-cell"><button type="button" class="patcherly-err-open" data-act="open" title="' + esc(t('open_details', 'Open details')) + '">'
      + '<span class="patcherly-err-line">' + severityDotHtml(it.severity) + '<strong class="patcherly-err-kind">' + esc(kindLabel(it)) + '</strong>'
      + '<span class="patcherly-err-msg patcherly-mono">' + esc(preview || ' - ') + '</span></span>'
      + '<span class="patcherly-err-meta">' + meta + '</span></button></td>'
      + '<td data-col="language" class="patcherly-muted">' + esc(lang || ' - ') + '</td>'
      + '<td data-col="last_seen" class="patcherly-nowrap">' + esc(opts.fmtDate(it.last_seen_at || it.created_at)) + '</td>'
      + '<td data-col="created" class="patcherly-nowrap">' + esc(opts.fmtDate(it.created_at)) + '</td>'
      + '<td data-col="status">' + statusCellHtml(it) + '</td>'
      + '<td data-col="actions" class="patcherly-row-actions">' + rowActionsHtml(it, opts.ctx) + '</td>'
      + '</tr>';
  }

  function emptyRowHtml(text, isError) {
    return '<tr class="patcherly-err-empty"><td colspan="99"' + (isError ? ' class="is-error"' : '') + '>' + esc(text) + '</td></tr>';
  }

  // ── Fix preview body (dashboard FixPreviewBody) ──
  function inlineMd(text) {
    return esc(text)
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*([^*]+)\*/g, '<em>$1</em>');
  }
  /** Small Markdown subset for AI explanations (dashboard formatAiExplanationHtml twin). */
  function aiExplanationHtml(md) {
    if (!md || !String(md).trim()) return '';
    var src = String(md).replace(/\r\n/g, '\n').trim();
    var fence = src.match(/^```(?:\w+)?\n([\s\S]*?)\n```$/);
    if (fence) src = fence[1].trim();
    var lines = src.split('\n');
    var parts = [];
    var i = 0;
    function take(re) {
      var items = [];
      while (i < lines.length && re.test(lines[i])) {
        items.push('<li>' + inlineMd(lines[i].replace(re, '')) + '</li>');
        i += 1;
      }
      return items.join('');
    }
    while (i < lines.length) {
      var line = lines[i];
      var h = line.match(/^(##|###)\s+(.+)$/);
      if (h) { parts.push(h[1] === '##' ? '<h4>' + inlineMd(h[2].trim()) + '</h4>' : '<h5>' + inlineMd(h[2].trim()) + '</h5>'); i += 1; continue; }
      if (/^\s*[-*]\s+/.test(line)) { parts.push('<ul>' + take(/^\s*[-*]\s+/) + '</ul>'); continue; }
      if (/^\s*\d+\.\s+/.test(line)) { parts.push('<ol>' + take(/^\s*\d+\.\s+/) + '</ol>'); continue; }
      if (!line.trim()) { i += 1; continue; }
      var para = [];
      while (i < lines.length && lines[i].trim() && !/^#{2,3}\s/.test(lines[i])
        && !/^\s*[-*]\s+/.test(lines[i]) && !/^\s*\d+\.\s+/.test(lines[i])) {
        para.push(lines[i]);
        i += 1;
      }
      parts.push('<p>' + inlineMd(para.join(' ')) + '</p>');
    }
    return parts.join('');
  }
  /** Unified diff with +/- line colouring; plain block when the text is not a diff. */
  function diffHtml(text) {
    var lines = String(text).split('\n');
    var looksDiff = lines.some(function (l) {
      return l.charAt(0) === '+' || l.charAt(0) === '-' || l.indexOf('@@') === 0 || l.indexOf('diff ') === 0;
    });
    if (!looksDiff) return '<pre class="patcherly-diff">' + esc(text) + '</pre>';
    return '<pre class="patcherly-diff">' + lines.map(function (line) {
      var cls = 'ctx';
      if (line.charAt(0) === '+' && line.indexOf('+++') !== 0) cls = 'add';
      else if (line.charAt(0) === '-' && line.indexOf('---') !== 0) cls = 'del';
      else if (/^(@@|diff |index |\+\+\+|---)/.test(line)) cls = 'meta';
      return '<span class="patcherly-diff__' + cls + '">' + esc(line || ' ') + '</span>';
    }).join('') + '</pre>';
  }
  function section(title, body) {
    return '<section class="patcherly-panel__section"><h3>' + esc(title) + '</h3>' + body + '</section>';
  }
  /**
   * Analysis & Patch tab. fix = upstream AnalysisResult { explanation, confidence, error_type,
   * patch: { patch, files_affected, lines_changed }, similar_failed_patch_found, failed_patch_info }.
   * opts: { termsUrl, termsLabel, termsNote, fmtDate }.
   */
  function fixPreviewHtml(fix, row, opts) {
    var f = F();
    opts = opts || {};
    if (!fix || typeof fix !== 'object') {
      return '<p class="patcherly-muted">' + esc(f.fixPreviewEmptyStateMessage ? f.fixPreviewEmptyStateMessage(row) : __('No proposed fix payload was returned.', 'patcherly')) + '</p>';
    }
    var html = '';
    var showConfidence = !(f.hasConcludedNoDraftDisposition ? f.hasConcludedNoDraftDisposition(row) : false);
    if (fix.explanation) {
      var conf = '';
      if (showConfidence && fix.confidence != null && f.confidenceTone) {
        var tone = f.confidenceTone(fix.confidence);
        var pct = f.formatConfidencePercent(fix.confidence);
        var norm = f.normalizeConfidence ? f.normalizeConfidence(fix.confidence) : null;
        if (tone) {
          conf = '<p class="patcherly-conf-row">' + esc(t('ai_confidence', 'AI confidence'))
            + '<span class="patcherly-conf-bar"><span class="patcherly-conf-bar__fill patcherly-conf--' + tone + '" style="width:' + Math.round((norm || 0) * 100) + '%"></span></span>'
            + '<strong class="patcherly-conf patcherly-conf--' + tone + '">' + esc(pct) + '</strong></p>';
        }
      }
      html += section(t('ai_found', 'What the AI found'), '<div class="patcherly-md">' + aiExplanationHtml(fix.explanation) + '</div>' + conf);
    }
    var patchObj = fix.patch && typeof fix.patch === 'object' ? fix.patch : null;
    var diffText = (patchObj && patchObj.patch) || fix.diff || fix.proposed_fix || fix.suggestion || fix.fix || '';
    if (diffText) {
      var files = patchObj && Array.isArray(patchObj.files_affected) ? patchObj.files_affected : [];
      var changed = patchObj && typeof patchObj.lines_changed === 'number' ? patchObj.lines_changed : 0;
      var summary = [];
      if (files.length) summary.push(files.length + ' ' + (files.length === 1 ? t('file', 'file') : t('files', 'files')));
      if (changed > 0) summary.push(changed + ' ' + (changed === 1 ? t('line_changed', 'line changed') : t('lines_changed', 'lines changed')));
      html += section(t('proposed_patch', 'Proposed patch'),
        (summary.length || files.length
          ? '<p class="patcherly-muted">' + esc(summary.join(' · ')) + (files.length ? ': <span class="patcherly-mono">' + files.map(esc).join(', ') + '</span>' : '') + '</p>'
          : '')
        + diffHtml(diffText)
        + '<p class="patcherly-muted">' + esc(t('backup_note', 'A backup of the file is saved on this server before the patch is applied. You can roll it back at any time.')) + '</p>');
    }
    if (fix.similar_failed_patch_found && fix.failed_patch_info && typeof fix.failed_patch_info === 'object') {
      var fp = fix.failed_patch_info;
      var rows = '';
      if (fp.error_id) {
        rows += '<dt>' + esc(t('prior_error', 'Prior error')) + '</dt><dd><button type="button" class="button-link" data-act="open_prior" data-prior-id="'
          + esc(fp.error_id) + '">' + esc(fp.error_id) + '</button></dd>';
      }
      if (fp.file_path) rows += '<dt>' + esc(t('file_label', 'File')) + '</dt><dd class="patcherly-mono">' + esc(fp.file_path) + '</dd>';
      if (fp.failure_reason && !fp.recurrence) rows += '<dt>' + esc(t('why_failed', 'Why it failed')) + '</dt><dd>' + esc(fp.failure_reason) + '</dd>';
      if (fp.failed_at) rows += '<dt>' + esc(t('when', 'When')) + '</dt><dd>' + esc(opts.fmtDate ? opts.fmtDate(fp.failed_at) : fp.failed_at) + '</dd>';
      html += section(t('patch_memory', 'Patch memory used'),
        '<p>' + esc(fp.recurrence ? fp.failure_reason : t('patch_memory_body', 'A similar prior patch on your site failed, so the AI was asked to avoid repeating it.')) + '</p>'
        + (rows ? '<dl class="patcherly-facts">' + rows + '</dl>' : ''));
    }
    if (!html) {
      return '<p class="patcherly-muted">' + esc(f.fixPreviewEmptyStateMessage ? f.fixPreviewEmptyStateMessage(row) : __('No proposed fix payload was returned.', 'patcherly')) + '</p>';
    }
    if (opts.termsUrl && f.canShowApproveFixAction && f.canShowApproveFixAction(row)) {
      html += '<p class="patcherly-muted patcherly-panel__terms">' + esc(opts.termsNote || __('AI fixes can be wrong. Applying this patch is your decision, so review it first.', 'patcherly'))
        + ' <a href="' + esc(opts.termsUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(opts.termsLabel || 'Terms') + '</a></p>';
    }
    return html;
  }

  // ── Side panel (replaces the preview-fix and full-error modals) ──
  var CALLOUT_TONE = { ok: 'ok', warn: 'warn', err: 'err', ai: 'ai', info: 'ai', neutral: 'neutral' };

  function overviewHtml(it, ctx, opts) {
    var f = F();
    var st = it.status || 'pending';
    var label = f.formatStatusLabel ? f.formatStatusLabel(st, it) : st;
    var kind = f.statusBadgeKind ? f.statusBadgeKind(st, it) : 'neutral';
    var text = (st === 'excluded' && f.excludedPathRuleLine && f.excludedPathRuleLine(it))
      || (f.formatStatusTooltip ? f.formatStatusTooltip(st, it) : '');
    var primary = busyState(it) ? null : primaryAction(it, ctx);
    var callout = '<div class="patcherly-callout patcherly-callout--' + (CALLOUT_TONE[kind] || 'neutral') + '">'
      + '<div class="patcherly-callout__body"><strong>' + esc(label) + '</strong><span>' + esc(text) + '</span></div>'
      + (primary ? buttonHtml(primary) : '') + '</div>';
    var full = f.errorFullText ? f.errorFullText(it) : (it.message || it.log_line || '');
    var lang = language(it);
    var facts = [
      [t('first_seen', 'First seen'), opts.fmtDate(it.created_at)],
      [t('last_seen', 'Last seen'), opts.fmtDate(it.last_seen_at || it.created_at)],
      [t('events_label', 'Events'), eventsLabel(occurrences(it))],
      [t('error_type', 'Error type'), it.error_type || ' - '],
      [t('severity', 'Severity'), severityLabel(it.severity) || ' - '],
      [t('language', 'Language'), [lang, it.code_framework || it.framework].filter(Boolean).join(' / ') || ' - '],
      [t('detected_in', 'Detected in'), filePath(it) || ' - ']
    ];
    return callout
      + section(t('error_log', 'Error log'), '<pre class="patcherly-log">' + esc(full || ' - ') + '</pre>')
      + section(t('facts', 'Details'), '<dl class="patcherly-facts">' + facts.map(function (r) {
        return '<dt>' + esc(r[0]) + '</dt><dd>' + esc(r[1]) + '</dd>';
      }).join('') + '</dl>');
  }

  /**
   * One error panel per page. opts: {
   *   fmtDate(value), ctx(), dashboardUrl,
   *   loadAnalysis(item) -> Promise<fix|null>  (Analysis & Patch tab, loaded once per open),
   *   onAction(act, id, button), terms: { url, label, note }
   * }
   */
  function createPanel(opts) {
    var root = null;
    var item = null;
    var tab = 'overview';
    var analysis = { id: null, state: 'idle', fix: null, error: '' };
    var lastFocus = null;

    function ctx() { return opts.ctx ? opts.ctx() : defaultCtx(); }
    function build() {
      root = document.createElement('div');
      root.className = 'patcherly-panel';
      root.hidden = true;
      root.innerHTML = '<div class="patcherly-panel__backdrop" data-close="1"></div>'
        + '<aside class="patcherly-panel__aside" role="dialog" aria-modal="true" aria-labelledby="patcherly-panel-title" tabindex="-1">'
        + '<header class="patcherly-panel__head"></header>'
        + '<div class="patcherly-panel__tabs" role="tablist" aria-label="' + esc(t('panel_sections', 'Error detail sections')) + '">'
        + '<button type="button" role="tab" data-tab="overview">' + esc(t('tab_overview', 'Overview')) + '</button>'
        + '<button type="button" role="tab" data-tab="analysis">' + esc(t('tab_analysis', 'Analysis & Patch')) + '</button>'
        + '</div><div class="patcherly-panel__body" role="tabpanel"></div><footer class="patcherly-panel__foot"></footer></aside>';
      document.body.appendChild(root);
      root.addEventListener('click', function (e) {
        var el = e.target;
        if (el && el.getAttribute && el.getAttribute('data-close') === '1') { close(); return; }
        var tabBtn = el && el.closest ? el.closest('[data-tab]') : null;
        if (tabBtn) { show(tabBtn.getAttribute('data-tab')); return; }
        var btn = el && el.closest ? el.closest('[data-act]') : null;
        if (!btn || btn.disabled || !item) return;
        e.preventDefault();
        var a = btn.getAttribute('data-act');
        if (a === 'preview_fix') { show('analysis'); return; }
        if (a === 'open_prior') { opts.onAction('open_prior', btn.getAttribute('data-prior-id'), btn); return; }
        opts.onAction(a, String(item.id), btn);
      });
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && root && !root.hidden && !document.querySelector('.patcherly-dialog:not([hidden])')) close();
      });
    }
    function headHtml() {
      var dash = String(opts.dashboardUrl || '').replace(/\/+$/, '');
      var link = dash && item.id && String(item.id).indexOf('demo-') !== 0
        ? '<a href="' + esc(dash + '/errors?error=' + encodeURIComponent(String(item.id)) + '&view=history') + '" target="_blank" rel="noopener noreferrer">'
          + esc(t('open_in_dashboard', 'Detail & history on the dashboard')) + ' ↗</a>'
        : '';
      return '<div class="patcherly-panel__pretitle">' + statusCellHtml(item)
        + (item.severity ? '<span class="patcherly-panel__sev">' + severityDotHtml(item.severity) + esc(severityLabel(item.severity)) + '</span>' : '')
        + '<span class="patcherly-muted">· ' + esc(eventsLabel(occurrences(item))) + '</span>'
        + '<button type="button" class="patcherly-panel__close" data-close="1" aria-label="' + esc(t('close', 'Close')) + '">' + icon('x') + '</button></div>'
        + '<h2 id="patcherly-panel-title">' + esc(kindLabel(item)) + '</h2>'
        + '<p class="patcherly-panel__meta">' + (filePath(item) ? '<span class="patcherly-mono">' + esc(filePath(item)) + '</span>' : '') + link + '</p>';
    }
    function footHtml() {
      var acts = panelActions(item, ctx());
      return acts.left.map(function (a) { return buttonHtml(a); }).join('')
        + '<span class="patcherly-panel__spacer"></span>'
        + acts.right.map(function (a) { return buttonHtml(a); }).join('');
    }
    function bodyHtml() {
      if (tab === 'overview') return overviewHtml(item, ctx(), opts);
      if (analysis.id !== String(item.id) || analysis.state === 'loading') {
        return '<p class="patcherly-muted">' + esc(t('loading', 'Loading…')) + '</p>';
      }
      if (analysis.state === 'error') {
        return '<p class="patcherly-callout patcherly-callout--err">' + esc(t('preview_failed', 'Could not load the analysis:') + ' ' + analysis.error) + '</p>';
      }
      return fixPreviewHtml(analysis.fix, item, { termsUrl: opts.terms && opts.terms.url, termsLabel: opts.terms && opts.terms.label, termsNote: opts.terms && opts.terms.note, fmtDate: opts.fmtDate });
    }
    function paint() {
      root.setAttribute('data-id', String(item.id));
      root.querySelector('.patcherly-panel__head').innerHTML = headHtml();
      root.querySelectorAll('[data-tab]').forEach(function (b) {
        var on = b.getAttribute('data-tab') === tab;
        b.setAttribute('aria-selected', on ? 'true' : 'false');
        b.classList.toggle('is-active', on);
      });
      root.querySelector('.patcherly-panel__body').innerHTML = bodyHtml();
      root.querySelector('.patcherly-panel__foot').innerHTML = footHtml();
    }
    function loadAnalysis() {
      var id = String(item.id);
      if (analysis.id === id && analysis.state !== 'error') return;
      analysis = { id: id, state: 'loading', fix: null, error: '' };
      Promise.resolve(opts.loadAnalysis ? opts.loadAnalysis(item) : null).then(function (fix) {
        if (analysis.id !== id) return;
        analysis.state = 'done';
        analysis.fix = fix;
        if (item && String(item.id) === id && tab === 'analysis') paint();
      }, function (err) {
        if (analysis.id !== id) return;
        analysis.state = 'error';
        analysis.error = (err && err.message) || 'unknown error';
        if (item && String(item.id) === id && tab === 'analysis') paint();
      });
    }
    function show(next) {
      tab = next === 'analysis' ? 'analysis' : 'overview';
      if (tab === 'analysis') loadAnalysis();
      paint();
    }
    function open(it, startTab) {
      if (!root) build();
      if (!item || String(item.id) !== String(it.id)) analysis = { id: null, state: 'idle', fix: null, error: '' };
      item = it;
      lastFocus = document.activeElement;
      root.hidden = false;
      document.body.classList.add('patcherly-panel-open');
      show(startTab || 'overview');
      root.querySelector('.patcherly-panel__aside').focus();
    }
    /** Repaint when the row changed (polling, after an action); reloads the analysis once. */
    function refresh(it) {
      if (!root || root.hidden || !item || String(item.id) !== String(it.id)) return;
      if (it.status !== item.status) analysis = { id: null, state: 'idle', fix: null, error: '' };
      item = it;
      if (tab === 'analysis') loadAnalysis();
      paint();
    }
    function close() {
      if (!root || root.hidden) return;
      root.hidden = true;
      document.body.classList.remove('patcherly-panel-open');
      item = null;
      if (lastFocus && lastFocus.focus && document.contains(lastFocus)) lastFocus.focus();
    }
    function currentId() { return root && !root.hidden && item ? String(item.id) : null; }
    return { open: open, refresh: refresh, close: close, currentId: currentId };
  }

  // ── Dialogs: Reject patch / Mark as manually patched (resolve null = closed, no API call) ──
  function choiceHtml(attr, labelKey, label, descKey, desc) {
    return '<button type="button" class="patcherly-choice" ' + attr + '>'
      + '<span class="patcherly-choice__label">' + esc(t(labelKey, label)) + '</span>'
      + (descKey ? '<span class="patcherly-choice__desc">' + esc(t(descKey, desc)) + '</span>' : '') + '</button>';
  }
  var MANUAL_CHOICES = choiceHtml('data-resolution="manual_suggestion"', 'reject_manual_suggestion', __('Used Patcherly fix suggestion', 'patcherly'), 'reject_manual_suggestion_desc', __('You applied or recreated the suggested fix yourself.', 'patcherly'))
    + choiceHtml('data-resolution="manual_own"', 'reject_manual_own', __('My own code', 'patcherly'), 'reject_manual_own_desc', __('You patched it with your own approach, not the AI suggestion.', 'patcherly'));

  function dialog(id, title, lead, stepsHtml) {
    var el = document.getElementById(id);
    if (el) return el;
    el = document.createElement('div');
    el.id = id;
    el.className = 'patcherly-dialog';
    el.hidden = true;
    el.setAttribute('role', 'dialog');
    el.setAttribute('aria-modal', 'true');
    el.setAttribute('aria-labelledby', id + '-title');
    el.innerHTML = '<div class="patcherly-dialog__backdrop" data-close="1"></div>'
      + '<div class="patcherly-dialog__card" tabindex="-1"><header><h3 id="' + id + '-title">' + esc(title) + '</h3>'
      + '<button type="button" class="patcherly-panel__close" data-close="1" aria-label="' + esc(t('close', 'Close')) + '">' + icon('x') + '</button></header>'
      + '<p class="patcherly-muted">' + esc(lead) + '</p>'
      + '<label class="patcherly-dialog__comment">' + esc(t('comment_label', 'Comment (optional)'))
      + '<textarea rows="2" maxlength="2000"></textarea><span class="patcherly-choice__desc">'
      + esc(t('comment_hint', 'Write it before you choose. It is shown in the error history.')) + '</span></label>'
      + stepsHtml + '</div>';
    document.body.appendChild(el);
    return el;
  }
  /** Resolves { choice, comment }, or null when closed. */
  function runDialog(el, onClick) {
    var comment = el.querySelector('textarea');
    comment.value = '';
    return new Promise(function (resolve) {
      function done(value) {
        el.hidden = true;
        el.removeEventListener('click', click);
        document.removeEventListener('keydown', key);
        resolve(value && { choice: value, comment: comment.value.trim() });
      }
      function click(e) {
        var target = e.target;
        if (target && target.getAttribute && target.getAttribute('data-close') === '1') { done(null); return; }
        var c = target && target.closest ? target.closest('.patcherly-choice, [data-back]') : null;
        if (c) onClick(c, done);
      }
      function key(e) { if (e.key === 'Escape') done(null); }
      el.addEventListener('click', click);
      document.addEventListener('keydown', key);
      el.hidden = false;
      el.querySelector('.patcherly-dialog__card').focus();
    });
  }
  /** choice: 'manual_suggestion' | 'manual_own' | 'patch_wrong' | 'analysis_wrong' | 'both_wrong' | 'not_needed'. */
  function chooseRejectResolution() {
    var el = dialog('patcherly-reject-dialog', t('reject_title', 'Reject patch'),
      t('reject_lead', 'How did you want to close this error? Your choice is recorded for metrics.'),
      '<div data-step="root">'
      + choiceHtml('data-choice="manual"', 'reject_fixed_myself', __('I fixed it myself', 'patcherly'), 'reject_fixed_myself_desc', __('You resolved this without applying the AI patch through Patcherly.', 'patcherly'))
      + choiceHtml('data-resolution="patch_wrong"', 'reject_patch_wrong', __('The patch is wrong', 'patcherly'), 'reject_patch_wrong_desc', __('Keep on the Errors list as Analyzed with a Bad patch badge. Approve stays hidden until you Re-analyze.', 'patcherly'))
      + choiceHtml('data-resolution="analysis_wrong"', 'reject_analysis_wrong', __('The analysis is wrong', 'patcherly'), 'reject_analysis_wrong_desc', __('Root cause looks wrong. Keep as Analyzed with Bad patch; Re-analyze when ready.', 'patcherly'))
      + choiceHtml('data-resolution="both_wrong"', 'reject_both_wrong', __('Both are wrong', 'patcherly'), 'reject_both_wrong_desc', __('Both the diagnosis and the patch are wrong. Keep as Analyzed with Bad patch; Re-analyze when ready.', 'patcherly'))
      + choiceHtml('data-resolution="not_needed"', 'reject_not_needed', __('I don’t want or need to fix this', 'patcherly'), 'reject_not_needed_desc', __('Close without fixing - moved to the ignored list with a Patch not needed badge.', 'patcherly'))
      + '</div><div data-step="manual" hidden><p class="patcherly-dialog__sub">' + esc(t('reject_manual_sublead', 'How did you fix it?')) + '</p>'
      + MANUAL_CHOICES + '<button type="button" class="button-link" data-back="1">' + esc(t('reject_back', 'Back')) + '</button></div>');
    function step(name) {
      el.querySelector('[data-step="root"]').hidden = name !== 'root';
      el.querySelector('[data-step="manual"]').hidden = name !== 'manual';
    }
    step('root');
    return runDialog(el, function (c, done) {
      if (c.hasAttribute('data-back')) { step('root'); return; }
      if (c.getAttribute('data-choice') === 'manual') { step('manual'); return; }
      var r = c.getAttribute('data-resolution');
      if (r) done(r);
    });
  }
  function pickResolution(el) {
    return runDialog(el, function (c, done) {
      var r = c.getAttribute('data-resolution');
      if (r) done(r);
    });
  }
  /** choice: 'manual_suggestion' | 'manual_own'. */
  function chooseMarkFixedResolution() {
    return pickResolution(dialog('patcherly-mark-fixed-dialog', t('mark_fixed_title', 'Mark as manually patched'),
      t('mark_fixed_lead', 'Confirm this error is resolved without another apply attempt.'), MANUAL_CHOICES));
  }
  /** choice: 'patch_didnt_fix' | 'patch_caused_issues' | 'user_decision' | 'other'. */
  function chooseRollbackReason() {
    return pickResolution(dialog('patcherly-rollback-dialog', t('rollback_title', 'Rollback patch'),
      t('rollback_lead', 'Choose a reason for rolling back this fix. This will restore the previous file state.'),
      choiceHtml('data-resolution="patch_didnt_fix"', 'rollback_didnt_fix', __('Patch didn’t fix the issue', 'patcherly'))
      + choiceHtml('data-resolution="patch_caused_issues"', 'rollback_caused_issues', __('Patch caused new problems', 'patcherly'))
      + choiceHtml('data-resolution="user_decision"', 'rollback_user_decision', __('Personal or operational decision', 'patcherly'))
      + choiceHtml('data-resolution="other"', 'rollback_other', __('Other', 'patcherly'))));
  }

  // ── Toasts (bottom-right, stacked) ──
  /** type: success | error | warning | info | ai. ms <= 0 keeps the toast until dismissed. */
  function toast(message, type, ms) {
    var wrap = document.getElementById('patcherly-toast-wrap');
    if (!wrap) {
      wrap = document.createElement('div');
      wrap.id = 'patcherly-toast-wrap';
      wrap.className = 'patcherly-toast-wrap';
      wrap.setAttribute('role', 'status');
      wrap.setAttribute('aria-live', 'polite');
      document.body.appendChild(wrap);
    }
    var kinds = { error: 1, warning: 1, info: 1, ai: 1, success: 1 };
    var el = document.createElement('div');
    el.className = 'patcherly-toast patcherly-toast--' + (kinds[type] ? type : 'success');
    var text = document.createElement('span');
    text.textContent = message;
    el.appendChild(text);
    function dismiss() {
      el.classList.remove('is-visible');
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 250);
    }
    var duration = typeof ms === 'number' ? ms : 3500;
    if (duration <= 0) {
      var x = document.createElement('button');
      x.type = 'button';
      x.className = 'patcherly-toast__dismiss';
      x.setAttribute('aria-label', t('close', 'Close'));
      x.textContent = '×';
      x.addEventListener('click', dismiss);
      el.appendChild(x);
    }
    wrap.appendChild(el);
    void el.offsetWidth;
    el.classList.add('is-visible');
    if (duration > 0) setTimeout(dismiss, duration);
  }

  // ── Status tabs + pager + selection wiring (same markup on Errors and Demo) ──
  /** Renders the tab strip; `counts` maps group -> number (missing = no chip). */
  function renderTabs(prefix, active, counts) {
    var el = document.getElementById(prefix + '-tabs');
    if (!el) return;
    el.innerHTML = STATUS_GROUPS.map(function (g) {
      var on = g === active;
      var n = counts && typeof counts[g] === 'number' ? counts[g] : null;
      return '<button type="button" role="tab" class="patcherly-tab' + (on ? ' is-active' : '') + '" aria-selected="' + (on ? 'true' : 'false') + '" data-group="' + g + '">'
        + esc(groupLabel(g)) + (n != null ? '<span class="patcherly-tab__count patcherly-tab__count--' + g + '">' + n + '</span>' : '') + '</button>';
    }).join('');
  }
  /** Showing x - y of n, page status and button state. meta: { total, offset, limit }. */
  function renderPager(prefix, meta) {
    var total = Math.max(0, meta.total || 0);
    var size = Math.max(1, meta.limit || 25);
    var pages = Math.max(1, Math.ceil(total / size));
    var index = Math.min(pages - 1, Math.floor(Math.max(0, meta.offset || 0) / size));
    var start = total ? index * size + 1 : 0;
    var end = total ? Math.min(total, (index + 1) * size) : 0;
    var summary = document.getElementById(prefix + '-pagination-summary');
    if (summary) {
      summary.innerHTML = total
        ? esc(t('showing', 'Showing')) + ' <strong>' + start + ' - ' + end + '</strong> ' + esc(t('of', 'of')) + ' <strong>' + total + '</strong>'
        : esc(t('no_items', '0 items'));
    }
    var status = document.getElementById(prefix + '-page-status');
    if (status) status.textContent = (index + 1) + ' / ' + pages;
    [['first', index <= 0], ['prev', index <= 0], ['next', index >= pages - 1], ['last', index >= pages - 1]].forEach(function (p) {
      var b = document.getElementById(prefix + '-page-' + p[0]);
      if (b) b.disabled = p[1];
    });
    return { index: index, pages: pages };
  }
  /** Header checkbox + bulk delete button visibility follow the row checkboxes. */
  function bindSelection(prefix, tbody, onBulkDelete) {
    var all = document.getElementById(prefix + '-cb-all');
    var bulk = document.getElementById(prefix + '-del-selected');
    function selectedIds() {
      return Array.prototype.map.call(tbody.querySelectorAll('.patcherly-row-cb:checked'), function (cb) {
        var tr = cb.closest('tr');
        return tr && tr.getAttribute('data-id');
      }).filter(Boolean);
    }
    function sync() {
      var boxes = tbody.querySelectorAll('.patcherly-row-cb');
      var n = selectedIds().length;
      if (all) {
        all.checked = boxes.length > 0 && n === boxes.length;
        all.indeterminate = n > 0 && n < boxes.length;
      }
      if (bulk) {
        bulk.hidden = n === 0;
        var label = bulk.querySelector('span');
        if (label) label.textContent = t('delete_selected', 'Delete selected') + ' (' + n + ')';
      }
    }
    if (all) {
      all.addEventListener('change', function () {
        tbody.querySelectorAll('.patcherly-row-cb').forEach(function (cb) { cb.checked = all.checked; });
        sync();
      });
    }
    tbody.addEventListener('change', function (e) {
      if (e.target && e.target.classList && e.target.classList.contains('patcherly-row-cb')) sync();
    });
    if (bulk) bulk.addEventListener('click', function (e) { e.preventDefault(); onBulkDelete(selectedIds()); });
    return { sync: sync, selectedIds: selectedIds };
  }

  global.PatcherlyErrorsUi = {
    STATUS_GROUPS: STATUS_GROUPS,
    statusGroup: statusGroup,
    groupStatuses: groupStatuses,
    kindLabel: kindLabel,
    severityDotHtml: severityDotHtml,
    statusCellHtml: statusCellHtml,
    primaryAction: primaryAction,
    panelActions: panelActions,
    defaultCtx: defaultCtx,
    rowHtml: rowHtml,
    emptyRowHtml: emptyRowHtml,
    columns: columns,
    fixPreviewHtml: fixPreviewHtml,
    createPanel: createPanel,
    chooseRejectResolution: chooseRejectResolution,
    chooseMarkFixedResolution: chooseMarkFixedResolution,
    chooseRollbackReason: chooseRollbackReason,
    toast: toast,
    renderTabs: renderTabs,
    renderPager: renderPager,
    bindSelection: bindSelection
  };
})(window);
