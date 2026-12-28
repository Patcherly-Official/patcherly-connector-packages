/**
 * Patcherly → Errors page controller. Rows, status tabs, the error panel, dialogs and
 * toasts come from patcherly-errors-ui.js (shared with the Demo page); this file loads
 * the list through the WP AJAX proxy (OAuth signing stays server-side) and runs actions.
 */
(function () {
  var cfg = window.PATCHERLY_ERRORS || { url: '', ttl: 60, defaultLimit: 25, adminNonce: '', oauthConnected: true, settingsUrl: '', dashboardUrl: '' };
  var UI = window.PatcherlyErrorsUi;
  var F = window.PatcherlyFormat || {};
  if (!UI) return;
  var __ = wp.i18n.__, _n = wp.i18n._n, sprintf = wp.i18n.sprintf;
  var P = 'patcherly-errors';
  function $(id) { return document.getElementById(id); }
  function setText(el, text) { if (el) el.textContent = text; }
  function ajaxUrl() { return typeof ajaxurl !== 'undefined' ? ajaxurl : ''; }

  function fmtDate(value) {
    if (value == null || value === '') return ' - ';
    if (F.formatDateTimeIso) {
      return F.formatDateTimeIso(value, {
        timezone: cfg.timezone,
        locale: cfg.locale,
        hour12: cfg.hour12,
        date_format: cfg.date_format,
        time_format: cfg.time_format
      });
    }
    return String(value);
  }

  // Legacy dismissed/manual stay out of the Status filter but count as Resolved in the tabs.
  var LEGACY_STATUSES = ['dismissed', 'manual'];
  var cols = UI.columns({ storage: window.localStorage, key: 'patcherly_errors_columns_v3', prefix: P });
  var errorsById = {};
  /** Error ids where disk apply succeeded but API apply-result is still catching up. */
  var localDiskApplyPendingSync = {};
  var listMeta = { total: 0, offset: 0, limit: 25, pageIndex: 0 };
  var group = 'needs';
  var pollTimer = null;
  var actionInFlight = false;
  var lastListFingerprint = '';
  var selection = null;
  var panel = null;

  function apiDownMessage() {
    return cfg.errApiDown || 'API is down: Retry in a few minutes.';
  }
  function isApiDownStatus(status) {
    return typeof status === 'number' && status >= 500;
  }
  function isApiDownPayload(payload) {
    if (!payload || typeof payload !== 'object') return false;
    if (typeof payload.http_code === 'number' && payload.http_code >= 500) return true;
    var text = String((typeof payload.error === 'string' && payload.error) || (typeof payload.message === 'string' && payload.message) || '').toLowerCase();
    return text.indexOf('upstream http 5') === 0
      || text.indexOf('api server unavailable') === 0
      || text.indexOf('api server timeout') === 0
      || text.indexOf('api server connection failed') === 0
      || text.indexOf('connection failed') === 0
      || text.indexOf('request failed') === 0;
  }
  function friendlyHttpError(status, payload) {
    if (isApiDownStatus(status) || isApiDownPayload(payload)) return apiDownMessage();
    if (payload && typeof payload.message === 'string' && payload.message) return payload.message;
    if (payload && typeof payload.error === 'string' && payload.error) return payload.error;
    return 'HTTP ' + status;
  }
  async function parseAjaxResponse(r) {
    var j = null;
    try { j = await r.json(); } catch (_) { /* non-JSON body (proxy HTML, etc.) */ }
    if (!r.ok) {
      var data = (j && typeof j === 'object' && j.data && typeof j.data === 'object') ? j.data : null;
      var err = new Error(friendlyHttpError(r.status, data));
      err.payload = data;
      err.httpStatus = r.status;
      throw err;
    }
    return j || {};
  }
  function withAdminNonce(url) {
    if (!cfg.adminNonce) return url;
    return url + (url.indexOf('?') === -1 ? '?' : '&') + '_ajax_nonce=' + encodeURIComponent(cfg.adminNonce);
  }
  function flushErrorsCache() {
    return fetch(withAdminNonce(ajaxUrl() + '?action=patcherly_flush_errors_cache'), { method: 'POST' });
  }
  async function doErrorAction(action, id, extra) {
    var fd = new FormData();
    fd.set('action', action);
    fd.set('error_id', id);
    fd.set('_ajax_nonce', cfg.adminNonce || '');
    if (extra) Object.keys(extra).forEach(function (k) { fd.set(k, extra[k]); });
    return parseAjaxResponse(await fetch(ajaxUrl(), { method: 'POST', body: fd }));
  }
  function dispositionText(key, fallback) {
    var d = (window.PATCHERLY_FORMAT && window.PATCHERLY_FORMAT.disposition) || {};
    return (d[key] != null && String(d[key]).trim()) ? String(d[key]) : fallback;
  }
  function showToast(message, type, ms) { UI.toast(message, type, ms); }
  function failureMessage(json, err) {
    return (err && err.message) || (json && json.data && (json.data.message || json.data.error)) || __('Action failed', 'patcherly');
  }
  function allItems() {
    return Object.keys(errorsById).map(function (k) { return errorsById[k]; });
  }

  // Stale-token notice is gated on `target_status === 'removed'` from the connector-status
  // endpoint to avoid false alarms from transient 401/403s (stale nonce, WAF, etc).
  async function maybeShowStaleTokenNotice() {
    try {
      var r = await fetch(withAdminNonce(ajaxUrl() + '?action=patcherly_smart_connect'), { method: 'POST' });
      if (!r.ok) return false;
      var j = await r.json();
      var data = (j && (j.data || j)) || {};
      var dryEl = $('patcherly-dry-run-notice');
      if (dryEl) {
        dryEl.style.display = data.dry_run === true ? '' : 'none';
        var link = $('patcherly-dry-run-notice-link');
        if (link) {
          var focus = (typeof data.targets_focus_url === 'string' && data.targets_focus_url) || '';
          link.href = focus || '#';
          link.style.display = data.dry_run === true && focus ? '' : 'none';
        }
      }
      if (data.target_status === 'removed') {
        var el = $('patcherly-stale-token');
        if (el) el.style.display = '';
        return true;
      }
    } catch (_) { /* fall back to the generic message */ }
    return false;
  }

  function updateEdgeRescueNotice(items) {
    var box = $('patcherly-edge-rescue-notice');
    var textEl = $('patcherly-edge-rescue-notice-text');
    if (!box || !textEl) return;
    var notice = F.edgeRescueNoticeFromErrors ? F.edgeRescueNoticeFromErrors(items || []) : null;
    textEl.textContent = notice || '';
    box.style.display = notice ? '' : 'none';
  }
  function edgeRescueToastDuration(error) {
    if (!F.localCacheApplyFallbackHint) return undefined;
    return F.localCacheApplyFallbackHint(error) ? (F.EDGE_RESCUE_TOAST_DURATION_MS || 0) : undefined;
  }

  // ── Local disk apply vs API status (fixed on disk, apply-result still syncing) ──
  function applyPendingLocalDiskSyncItem(it) {
    if (!it || !it.id || !localDiskApplyPendingSync[it.id]) return it;
    var apiStatus = (it.status || '').trim();
    if (apiStatus === 'failed') {
      return Object.assign({}, it, { status: 'fixed', apply_dispatch_ok: true, apply_dispatch_error: null, local_disk_apply_pending_sync: true });
    }
    if (apiStatus === 'fixed') {
      delete localDiskApplyPendingSync[it.id];
      return Object.assign({}, it, { local_disk_apply_pending_sync: false });
    }
    return it;
  }
  function noteLocalDiskApplySuccess(id, localApply) {
    if (!errorsById[id] || !localApply || !localApply.attempted || !localApply.success) return;
    errorsById[id].status = 'fixed';
    errorsById[id].apply_dispatch_ok = true;
    errorsById[id].apply_dispatch_error = null;
    if (localApply.apply_result_reported !== false) {
      delete localDiskApplyPendingSync[id];
      delete errorsById[id].local_disk_apply_pending_sync;
    } else {
      localDiskApplyPendingSync[id] = true;
      errorsById[id].local_disk_apply_pending_sync = true;
      showToast(F.localCacheStatusRefreshHint ? F.localCacheStatusRefreshHint() : __('The fix was applied on this site. Error status will refresh in a few moments.', 'patcherly'), 'info');
    }
    refreshErrorRow(id);
  }

  // ── Rendering ──
  function rowOpts() {
    return { ctx: UI.defaultCtx(), fmtDate: fmtDate, isVisible: cols.isVisible };
  }
  function renderRows(items) {
    var tbody = $(P + '-tbody');
    if (!tbody) return;
    errorsById = {};
    if (!items.length) {
      tbody.innerHTML = UI.emptyRowHtml(__('No matching errors', 'patcherly'));
    } else {
      var opts = rowOpts();
      tbody.innerHTML = items.map(function (raw) {
        var it = applyPendingLocalDiskSyncItem(raw);
        if (it && it.id) errorsById[it.id] = it;
        return UI.rowHtml(it, opts);
      }).join('');
    }
    cols.apply();
    if (selection) selection.sync();
    var openId = panel && panel.currentId();
    if (openId && errorsById[openId]) panel.refresh(errorsById[openId]);
  }
  function rowFor(id) {
    return document.querySelector('#' + P + '-tbody tr[data-id="' + String(id).replace(/"/g, '') + '"]');
  }
  function refreshErrorRow(id) {
    var it = errorsById[id];
    var tr = rowFor(id);
    if (!it || !tr) return;
    var cb = tr.querySelector('.patcherly-row-cb');
    var holder = document.createElement('tbody');
    holder.innerHTML = UI.rowHtml(it, rowOpts());
    var fresh = holder.firstChild;
    if (cb && cb.checked) fresh.querySelector('.patcherly-row-cb').checked = true;
    tr.parentNode.replaceChild(fresh, tr);
    cols.apply(fresh);
    if (panel) panel.refresh(it);
  }
  function renderLoadingRows() {
    var tbody = $(P + '-tbody');
    if (tbody && F.tableSkeletonRowsHtml) tbody.innerHTML = F.tableSkeletonRowsHtml(5, 6);
  }
  function errorsListFingerprint(items) {
    return items.map(function (it) {
      it = it || {};
      return [it.id, it.status, it.resolution, it.resolution_path, it.ignore_reason, it.apply_dispatch_ok,
        it.apply_dispatch_error, JSON.stringify(it.apply_failure || null), it.apply_stalled_at, it.fix_cached_on_connector, it.target_edge_rescue_blocked,
        it.executed_at, it.occurrences_count, it.last_seen_at, it.severity].join('|');
    }).join(';;');
  }
  function managePolling(items) {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    var active = F.needsActivePolling ? F.needsActivePolling(items) : false;
    if (!active && !actionInFlight) return;
    pollTimer = setInterval(function () { loadErrors({ silent: true }); }, actionInFlight ? 3000 : 8000);
  }

  // ── Filters + status tabs ──
  function statusOptions() {
    var sel = $(P + '-flt-status');
    var values = sel ? Array.prototype.map.call(sel.options, function (o) { return o.value; }).filter(Boolean) : [];
    return values.concat(LEGACY_STATUSES);
  }
  function filterValues() {
    return {
      status: ($(P + '-flt-status') || {}).value || '',
      severity: ($(P + '-flt-sev') || {}).value || '',
      language: (($(P + '-flt-lang') || {}).value || '').trim()
    };
  }
  /** API status + include_ignored for the current tab, or for the Status filter when set. */
  function statusQuery() {
    var v = filterValues().status;
    if (v) return { status: v, includeIgnored: false, active: UI.statusGroup(v) };
    if (group === 'all') return { status: '', includeIgnored: true, active: 'all' };
    return { status: UI.groupStatuses(group, statusOptions()).join(','), includeIgnored: group === 'ignored', active: group };
  }
  function syncFilterUi(active) {
    var counts = {};
    counts[active] = listMeta.total;
    UI.renderTabs(P, active, counts);
    var f = filterValues();
    var clear = $(P + '-flt-clear');
    if (clear) clear.hidden = !(f.status || f.severity || f.language);
  }

  // ── Loading ──
  async function loadErrors(opts) {
    opts = opts || {};
    var silent = !!opts.silent;
    var msg = $(P + '-list-msg');
    var tbody = $(P + '-tbody');
    var q = statusQuery();
    // wp_localize_script stringifies booleans ("1"/""); treat any falsy as disconnected.
    if (!cfg.oauthConnected) {
      if (tbody) tbody.innerHTML = UI.emptyRowHtml(' - ');
      listMeta.total = 0;
      UI.renderPager(P, { total: 0, offset: 0, limit: listMeta.limit });
      syncFilterUi(q.active);
      managePolling([]);
      updateEdgeRescueNotice([]);
      return;
    }
    if (!cfg.url) { setText(msg, __('Missing Patcherly URL', 'patcherly')); return; }
    if (!silent) {
      setText(msg, __('Loading…', 'patcherly'));
      renderLoadingRows();
    }
    try {
      var offset = listMeta.pageIndex * listMeta.limit;
      var f = filterValues();
      var fd = new FormData();
      fd.set('action', 'patcherly_errors_list');
      if (q.status) fd.set('status', q.status);
      if (q.includeIgnored) fd.set('include_ignored', 'true');
      if (f.severity) fd.set('severity', f.severity);
      if (f.language) fd.set('language', f.language);
      fd.set('limit', String(listMeta.limit));
      fd.set('offset', String(offset));
      // Always bypass the PHP list transient so status matches the dashboard.
      fd.set('ttl', '0');
      fd.set('_ajax_nonce', cfg.adminNonce || '');
      var payload = await parseAjaxResponse(await fetch(ajaxUrl(), { method: 'POST', body: fd, credentials: 'same-origin' }));
      var items = Array.isArray(payload.items) ? payload.items : (Array.isArray(payload) ? payload : []);
      var total = typeof payload.total === 'number' ? payload.total : items.length;
      var metaChanged = listMeta.total !== total || listMeta.offset !== offset;
      listMeta.total = total;
      listMeta.offset = typeof payload.offset === 'number' ? payload.offset : offset;
      var fingerprint = errorsListFingerprint(items);
      if (!silent || metaChanged || fingerprint !== lastListFingerprint) {
        renderRows(items);
        lastListFingerprint = fingerprint;
        setText(msg, '');
      }
      listMeta.pageIndex = UI.renderPager(P, listMeta).index;
      syncFilterUi(q.active);
      updateEdgeRescueNotice(items);
      managePolling(items);
      if (!items.length && total > 0 && listMeta.pageIndex > 0) {
        listMeta.pageIndex -= 1;
        return loadErrors(opts);
      }
    } catch (e) {
      var text = (e && e.message) || __('Failed to load errors', 'patcherly');
      if (tbody) tbody.innerHTML = UI.emptyRowHtml(text, true);
      listMeta.total = 0;
      UI.renderPager(P, { total: 0, offset: 0, limit: listMeta.limit });
      managePolling([]);
      updateEdgeRescueNotice([]);
      // 401/403: ask the API why. `target_status === 'removed'` unhides the PHP banner;
      // any other cause (stale nonce, WAF) gets an inline message instead.
      if (text.indexOf('401') !== -1 || text.indexOf('403') !== -1) {
        maybeShowStaleTokenNotice().then(function (shown) {
          setText(msg, shown ? '' : __('Patcherly rejected the request - reload this page and try again.', 'patcherly'));
        });
        return;
      }
      if (isApiDownStatus(e && e.httpStatus) || isApiDownPayload(e && e.payload) || text === apiDownMessage()
        || text.indexOf('Failed to fetch') !== -1 || text.indexOf('NetworkError') !== -1) {
        setText(msg, apiDownMessage());
        return;
      }
      /* translators: %s: error message */
      setText(msg, sprintf(__('Failed: %s', 'patcherly'), text));
    }
  }
  function reload() { return loadErrors({ silent: true }); }

  // ── Actions ──
  var HANDLERS = {
    analyze: 'patcherly_error_analyze',
    retry_analysis: 'patcherly_error_retry_analysis',
    approve_fix: 'patcherly_error_apply_fix',
    retry_apply: 'patcherly_error_retry_apply',
    restore: 'patcherly_error_restore',
    ignore: 'patcherly_error_ignore'
  };
  function setBusy(btn, busy) {
    if (!btn) return;
    btn.disabled = !!busy;
    btn.classList.toggle('is-busy', !!busy);
    var svg = btn.querySelector('svg');
    if (busy) {
      btn.setAttribute('data-busy-html', btn.innerHTML);
      if (svg && F.iconHtml) svg.outerHTML = F.iconHtml('loader');
    } else if (btn.hasAttribute('data-busy-html')) {
      btn.innerHTML = btn.getAttribute('data-busy-html');
      btn.removeAttribute('data-busy-html');
    }
  }
  /** Runs one upstream action with busy state and fast polling while it is in flight. */
  async function runAction(btn, work) {
    setBusy(btn, true);
    actionInFlight = true;
    managePolling(allItems());
    try {
      await work();
    } catch (err) {
      showToast(failureMessage(null, err), 'error');
    } finally {
      if (btn && document.contains(btn)) setBusy(btn, false);
      actionInFlight = false;
      managePolling(allItems());
    }
  }
  function toastLocalApply(local) {
    if (local.success && local.dry_run) {
      showToast(__('This site is in Dry-run mode: fixes are only previewed.', 'patcherly'), 'info');
    } else if (local.success) {
      showToast(local.cache_warmed ? __('Fix fetched and applied on this site.', 'patcherly') : __('Patch applied from local cache on this site.', 'patcherly'), 'success');
    } else {
      /* translators: %s: error message */
      showToast(local.message ? sprintf(__('Local cache apply failed: %s', 'patcherly'), local.message) : __('Local cache apply failed.', 'patcherly'), 'warning');
    }
  }
  function toastType(level) {
    return level === 'warning' ? 'warning' : (level === 'info' ? 'info' : 'success');
  }
  /** The badge already shows a patch on its way; a pull request to merge or a problem does need a toast. */
  function worthAToast(feedback, upstream) {
    return feedback.level !== 'success' || !!(upstream && upstream.apply_dispatch_channel === 'github_pr');
  }
  function toastActionResult(act, id, data) {
    // Analyze needs no toast: the status badge already turns to Analyzing.
    if (act !== 'approve_fix' && act !== 'retry_apply') return;
    var local = data.local_cache_apply || null;
    if (local && local.attempted) {
      toastLocalApply(local);
      if (local.success && !local.dry_run) noteLocalDiskApplySuccess(id, local);
      return;
    }
    var upstream = data.upstream || null;
    if (act === 'approve_fix') {
      var fb = upstream && F.formatApproveDispatchFeedback ? F.formatApproveDispatchFeedback(upstream) : { level: 'success', message: __('Patch approved.', 'patcherly') };
      if (worthAToast(fb, upstream)) showToast(fb.message, toastType(fb.level), upstream ? edgeRescueToastDuration(upstream) : undefined);
      return;
    }
    if (upstream && upstream.apply_dispatch_ok === false) {
      var short = F.formatApplyDispatchFailureMessage ? F.formatApplyDispatchFailureMessage(upstream) : null;
      var hint = F.localCacheApplyFallbackHint ? F.localCacheApplyFallbackHint(upstream) : null;
      showToast(short || __('Retry Patch failed to dispatch.', 'patcherly'),
        hint ? 'info' : 'warning', hint ? edgeRescueToastDuration(upstream) : undefined);
      return;
    }
    var rf = upstream && F.formatRetryDispatchFeedback ? F.formatRetryDispatchFeedback(upstream) : { level: 'success', message: __('Apply re-dispatched - waiting for the connector.', 'patcherly') };
    if (worthAToast(rf, upstream)) showToast(rf.message, toastType(rf.level));
  }
  function removeRows(ids) {
    ids.forEach(function (id) {
      delete errorsById[id];
      var tr = rowFor(id);
      if (tr) tr.remove();
      if (panel && panel.currentId() === String(id)) panel.close();
    });
    if (selection) selection.sync();
  }

  async function handleAction(act, id, btn) {
    var it = errorsById[id] || { id: id };
    if (act === 'open') { panel.open(it, 'overview'); return; }
    if (act === 'preview_fix') { panel.open(it, 'analysis'); return; }
    if (act === 'open_prior') { openPriorError(id); return; }
    if (act === 'rollback') {
      var rollback = await UI.chooseRollbackReason();
      if (!rollback) return;
      await runAction(btn, async function () {
        var jR = await doErrorAction('patcherly_error_rollback', id, { rollback_reason: rollback.choice, comment: rollback.comment });
        if (jR && jR.success === false) showToast(failureMessage(jR), 'error');
        else await reload();
      });
      return;
    }
    if (act === 'reject_patch') {
      if (F.canShowRejectPatchAction && !F.canShowRejectPatchAction(it.status)) {
        showToast(__('Reject patch is only available after analysis. Use Hide Error & Ignore or Delete.', 'patcherly'), 'error');
        return;
      }
      var rejected = await UI.chooseRejectResolution();
      if (!rejected) return;
      var resolution = rejected.choice;
      await runAction(btn, async function () {
        var jReject = await doErrorAction('patcherly_error_reject_patch', id, { resolution: resolution, comment: rejected.comment });
        if (jReject && jReject.success === false) { showToast(failureMessage(jReject), 'error'); return; }
        if (resolution === 'not_needed') {
          showToast(dispositionText('toast_patch_not_needed', 'Moved to Ignored.'), 'warning');
        } else if (resolution === 'manual_suggestion' || resolution === 'manual_own') {
          showToast(dispositionText('toast_mark_fixed', 'Marked as fixed.'), 'warning');
        }
        await reload();
      });
      return;
    }
    if (act === 'mark_fixed') {
      var fixed = await UI.chooseMarkFixedResolution();
      if (!fixed) return;
      await runAction(btn, async function () {
        var jFixed = await doErrorAction('patcherly_error_mark_fixed', id, { resolution: fixed.choice, comment: fixed.comment });
        if (jFixed && jFixed.success === false) { showToast(failureMessage(jFixed), 'error'); return; }
        showToast(dispositionText('toast_mark_fixed', 'Marked as fixed.'), 'warning');
        await reload();
      });
      return;
    }
    if (act === 'delete') {
      if (F.canDeleteError && !F.canDeleteError(it)) {
        showToast((F.errorDeleteBlockedReason && F.errorDeleteBlockedReason(it)) || __('Delete is not allowed for this error.', 'patcherly'), 'error');
        return;
      }
      await runAction(btn, async function () {
        var jD = await doErrorAction('patcherly_error_delete', id);
        if (jD && jD.success === false) { showToast(failureMessage(jD), 'error'); return; }
        removeRows([id]);
        showToast(__('Error deleted.', 'patcherly'), 'success');
      });
      return;
    }
    var handler = HANDLERS[act];
    if (!handler) return;
    await runAction(btn, async function () {
      // The row already shows its safety warning, so this click is the confirmation.
      var confirmsWarning = act === 'approve_fix' && it.status === 'manual_review_required' && it.safety_warning;
      var jX = await doErrorAction(handler, id, confirmsWarning ? { acknowledge_safety_warning: '1' } : null);
      if (jX && jX.success === false) {
        if (act === 'ignore') showToast((jX.data && jX.data.message) || __('Hide Error & Ignore failed.', 'patcherly'), 'warning');
        else showToast(failureMessage(jX), 'error');
        return;
      }
      toastActionResult(act, id, (jX && jX.data) || {});
      await reload();
    });
  }

  /** Patch memory link: pulse the prior error's row when it is on this page, then open it. */
  async function openPriorError(priorId) {
    priorId = String(priorId || '').trim();
    if (!priorId) return;
    var tr = rowFor(priorId);
    panel.close();
    if (tr) {
      try { tr.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (_) { /* old browsers */ }
      tr.classList.add('patcherly-error-row-focus-pulse');
      var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      await new Promise(function (resolve) { window.setTimeout(resolve, reduce ? 100 : 1000); });
      tr.classList.remove('patcherly-error-row-focus-pulse');
    } else {
      showToast(__('Prior error is not on this page - opening its fix preview.', 'patcherly'), 'info');
    }
    panel.open(errorsById[priorId] || { id: priorId }, 'analysis');
  }

  /** Analysis & Patch tab: GET /v1/errors/{id}/fix through the WP proxy. */
  async function loadAnalysis(it) {
    if (it.status && F.errorMayHaveAnalysisRecord && !F.errorMayHaveAnalysisRecord(it.status)) return null;
    var j = await doErrorAction('patcherly_error_preview_fix', String(it.id));
    var data = (j && j.data) || {};
    if (data.fix_cached_on_connector && errorsById[it.id] && !errorsById[it.id].fix_cached_on_connector) {
      errorsById[it.id].fix_cached_on_connector = true;
      updateEdgeRescueNotice(allItems());
      refreshErrorRow(it.id);
      showToast(__('Fix saved on this site.', 'patcherly'), 'info');
    }
    return data.fix && typeof data.fix === 'object' ? data.fix : null;
  }

  async function bulkDelete(ids) {
    if (!ids.length) return;
    var deletable = ids.filter(function (id) { return F.canDeleteError ? F.canDeleteError(errorsById[id]) : true; });
    if (!deletable.length) {
      showToast(__('Selected errors cannot be deleted after apply. Use Hide Error & Ignore instead.', 'patcherly'), 'error');
      return;
    }
    if (deletable.length < ids.length && !window.confirm(sprintf(
      /* translators: 1: errors that can be deleted, 2: selected errors, 3: errors that cannot be deleted */
      __('Delete %1$d of %2$d selected errors? %3$d cannot be deleted after apply - use Hide Error & Ignore for those.', 'patcherly'),
      deletable.length, ids.length, ids.length - deletable.length
    ))) {
      return;
    }
    try {
      var fd = new FormData();
      fd.set('action', 'patcherly_error_bulk_delete');
      fd.set('ids', JSON.stringify(deletable));
      fd.set('_ajax_nonce', cfg.adminNonce || '');
      var j = await parseAjaxResponse(await fetch(ajaxUrl(), { method: 'POST', body: fd }));
      if (j && j.success === false) {
        showToast((j.data && (j.data.message || j.data.error)) || __('Delete failed.', 'patcherly'), 'error');
        return;
      }
      removeRows(deletable);
      try { await flushErrorsCache(); } catch (_) { /* the list reload bypasses the cache anyway */ }
      reload();
      showToast(/* translators: %d: number of errors */
        sprintf(_n('%d error deleted.', '%d errors deleted.', deletable.length, 'patcherly'), deletable.length), 'success');
    } catch (err) {
      /* translators: %s: error message */
      showToast(sprintf(__('Delete failed: %s', 'patcherly'), (err && err.message) || __('Unknown error', 'patcherly')), 'error');
    }
  }

  // ── Wiring ──
  function bind() {
    var tbody = $(P + '-tbody');
    panel = UI.createPanel({
      fmtDate: fmtDate,
      dashboardUrl: cfg.dashboardUrl,
      loadAnalysis: loadAnalysis,
      onAction: function (act, id, btn) { handleAction(act, id, btn); },
      terms: { url: cfg.termsAiFixesUrl, label: cfg.termsLabel, note: cfg.applyTermsNote }
    });
    if (tbody) {
      tbody.addEventListener('click', function (e) {
        var btn = e.target && e.target.closest ? e.target.closest('[data-act]') : null;
        var tr = btn && btn.closest('tr[data-id]');
        if (!btn || !tr || btn.disabled) return;
        e.preventDefault();
        handleAction(btn.getAttribute('data-act'), tr.getAttribute('data-id'), btn);
      });
      selection = UI.bindSelection(P, tbody, bulkDelete);
    }

    var refresh = $('patcherly-errors-refresh');
    if (refresh) {
      refresh.addEventListener('click', function (e) {
        e.preventDefault();
        setText($(P + '-list-msg'), __('Refreshing…', 'patcherly'));
        flushErrorsCache().finally(function () { loadErrors(); });
      });
    }

    var limitEl = $(P + '-flt-limit');
    if (limitEl) {
      var initial = String(cfg.defaultLimit || '25');
      limitEl.value = ['10', '25', '50', '100'].indexOf(initial) === -1 ? '25' : initial;
      listMeta.limit = parseInt(limitEl.value, 10);
      limitEl.addEventListener('change', function () {
        var fd = new FormData();
        fd.set('action', 'patcherly_save_default_limit');
        fd.set('value', limitEl.value);
        fd.set('_ajax_nonce', cfg.adminNonce || '');
        fetch(ajaxUrl(), { method: 'POST', body: fd }).catch(function () { /* preference only */ });
        listMeta.limit = parseInt(limitEl.value, 10) || 25;
        listMeta.pageIndex = 0;
        loadErrors();
      });
    }

    function filtersChanged() {
      listMeta.pageIndex = 0;
      loadErrors();
    }
    var filterIds = [P + '-flt-status', P + '-flt-sev', P + '-flt-lang'];
    filterIds.forEach(function (id) {
      var el = $(id);
      if (el) el.addEventListener('change', filtersChanged);
    });
    var lang = $(P + '-flt-lang');
    if (lang) {
      lang.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') { e.preventDefault(); filtersChanged(); }
      });
    }
    var clear = $(P + '-flt-clear');
    if (clear) {
      clear.addEventListener('click', function (e) {
        e.preventDefault();
        filterIds.forEach(function (id) { if ($(id)) $(id).value = ''; });
        filtersChanged();
      });
    }
    var tabs = $(P + '-tabs');
    if (tabs) {
      tabs.addEventListener('click', function (e) {
        var b = e.target && e.target.closest ? e.target.closest('[data-group]') : null;
        if (!b) return;
        group = b.getAttribute('data-group');
        if ($(P + '-flt-status')) $(P + '-flt-status').value = '';
        filtersChanged();
      });
    }

    function lastPage() { return Math.max(1, Math.ceil(listMeta.total / listMeta.limit)) - 1; }
    var pageTargets = {
      first: function () { return 0; },
      prev: function () { return listMeta.pageIndex - 1; },
      next: function () { return listMeta.pageIndex + 1; },
      last: lastPage
    };
    Object.keys(pageTargets).forEach(function (name) {
      var b = $(P + '-page-' + name);
      if (!b) return;
      b.addEventListener('click', function (e) {
        e.preventDefault();
        listMeta.pageIndex = Math.min(lastPage(), Math.max(0, pageTargets[name]()));
        loadErrors();
      });
    });

    cols.bindMenu(function () { renderRows(allItems()); });
    cols.apply();
    if (F.bindLegendButton) F.bindLegendButton(P + '-legend-open');
  }

  function start() { bind(); loadErrors(); }
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);
})();
