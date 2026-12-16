(function(){
  var cfg = window.PATCHERLY_ERRORS || { url: '', ttl: 60, defaultLimit: 25, adminNonce: '', oauthConnected: true, settingsUrl: '', dashboardUrl: '' };
  function $(id){ return document.getElementById(id); }
  function setText(el, t){ if(el) el.textContent = t; }
  function esc(s){ if(s==null) return ''; return (''+s).replace(/[&<>]/g, function(c){return ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]);}); }
  function fmtDate(s){
    if (s == null || s === '') return ' - ';
    var F = window.PatcherlyFormat;
    if (F && F.formatDateTimeIso) {
      return F.formatDateTimeIso(s, {
        timezone: cfg.timezone,
        locale: cfg.locale,
        hour12: cfg.hour12,
        date_format: cfg.date_format,
        time_format: cfg.time_format
      });
    }
    try{ var d=new Date(s); if(!isNaN(d)) return d.toLocaleString(); }catch(_){ }
    return s;
  }

  // Column visibility - every column except Actions is togglable; choice persists in localStorage.
  // The Demo page uses a sibling module with sessionStorage so the demo can't touch WP state.
  // Defaults match the dashboard minus Language (hidden by default; one click in the Columns menu).
  var COLUMNS = [
    { id: 'created',  label: 'Detected',  required: false },
    { id: 'severity', label: 'Severity',  required: false },
    { id: 'status',   label: 'Status',    required: false },
    { id: 'language', label: 'Language',  required: false },
    { id: 'message',  label: 'Error',     required: false },
    { id: 'actions',  label: 'Actions',   required: true  }
  ];
  var COLUMNS_DEFAULT_VISIBLE = ['created', 'severity', 'status', 'message', 'actions'];
  var COLUMNS_KEY = 'patcherly_errors_columns_v2';
  var COLUMNS_KEY_LEGACY = 'patcherly_errors_columns_v1';
  function normalizeVisibleColumnIds(arr) {
    var known = {};
    COLUMNS.forEach(function (c) { known[c.id] = true; });
    var out = [];
    for (var i = 0; i < arr.length; i++) {
      var id = arr[i];
      // v1 stored the error-text column as `error` before we split Language vs Error.
      if (id === 'error') { id = 'message'; }
      if (known[id] && out.indexOf(id) === -1) { out.push(id); }
    }
    if (out.indexOf('actions') === -1) { out.push('actions'); }
    return out;
  }
  function loadVisible() {
    try {
      var raw = window.localStorage.getItem(COLUMNS_KEY);
      if (!raw) { raw = window.localStorage.getItem(COLUMNS_KEY_LEGACY); }
      if (raw) {
        var arr = normalizeVisibleColumnIds(JSON.parse(raw));
        if (Array.isArray(arr) && arr.length) {
          // After the Message→Error rename, stale prefs often hid the text column entirely.
          if (arr.indexOf('message') === -1) {
            var actionsIdx = arr.indexOf('actions');
            if (actionsIdx === -1) { arr.push('message'); }
            else { arr.splice(actionsIdx, 0, 'message'); }
          }
          if (!window.localStorage.getItem(COLUMNS_KEY)) { saveVisible(arr); }
          return arr;
        }
      }
    } catch (_) { /* fall through to defaults */ }
    return COLUMNS_DEFAULT_VISIBLE.slice();
  }
  function saveVisible(arr) {
    try { window.localStorage.setItem(COLUMNS_KEY, JSON.stringify(arr)); } catch (_) {}
  }
  var visibleColumns = loadVisible();
  var errorsById = {};
  /** Error ids where disk apply succeeded but API apply-result is still catching up. */
  var localDiskApplyPendingSync = {};
  var listMeta = { total: 0, offset: 0, limit: 25, pageIndex: 0 };
  var pollTimer = null;
  var actionInFlight = false;
  var lastListFingerprint = '';

  function copy(key, fallback) {
    return (cfg && cfg[key]) || fallback;
  }
  function apiDownMessage() {
    return copy('errApiDown', 'API is down: Retry in a few minutes.');
  }
  function isApiDownStatus(status) {
    return status === 502 || status === 503 || status === 504 || (typeof status === 'number' && status >= 500);
  }
  function isApiDownPayload(payload) {
    if (!payload || typeof payload !== 'object') return false;
    if (typeof payload.http_code === 'number' && payload.http_code >= 500) return true;
    var text = (typeof payload.error === 'string' && payload.error)
      || (typeof payload.message === 'string' && payload.message)
      || '';
    if (!text) return false;
    var lc = text.toLowerCase();
    return lc.indexOf('upstream http 5') === 0
      || lc.indexOf('api server unavailable') === 0
      || lc.indexOf('api server timeout') === 0
      || lc.indexOf('api server connection failed') === 0
      || lc.indexOf('connection failed') === 0
      || lc.indexOf('request failed') === 0;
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

  function getPageSize() {
    var el = $('patcherly-flt-limit');
    var n = parseInt((el && el.value) || String(cfg.defaultLimit || 25), 10);
    if (!n || n < 1) n = 25;
    if (n > 100) n = 100;
    return n;
  }

  function getPageCount(total, pageSize) {
    var size = Math.max(1, pageSize || 1);
    return Math.max(1, Math.ceil(Math.max(0, total) / size));
  }

  function clampPageIndex(pageIndex, total, pageSize) {
    var maxIndex = getPageCount(total, pageSize) - 1;
    if (pageIndex < 0) return 0;
    if (pageIndex > maxIndex) return maxIndex;
    return pageIndex;
  }

  function renderPagination(meta) {
    var summary = $('patcherly-pagination-summary');
    var statusEl = $('patcherly-page-status');
    var btnFirst = $('patcherly-page-first');
    var btnPrev = $('patcherly-page-prev');
    var btnNext = $('patcherly-page-next');
    var btnLast = $('patcherly-page-last');
    var total = Math.max(0, meta.total || 0);
    var pageSize = Math.max(1, meta.limit || getPageSize());
    var offset = Math.max(0, meta.offset || 0);
    var pageIndex = clampPageIndex(meta.pageIndex || 0, total, pageSize);
    var pageCount = getPageCount(total, pageSize);
    var rangeStart = total === 0 ? 0 : offset + 1;
    var rangeEnd = total === 0 ? 0 : Math.min(offset + pageSize, total);

    if (summary) {
      summary.textContent = total
        ? (rangeStart + ' - ' + rangeEnd + ' of ' + total + ' items')
        : '0 items';
    }
    if (statusEl) {
      statusEl.textContent = 'Page ' + (pageIndex + 1) + ' of ' + pageCount;
    }
    var atStart = pageIndex <= 0;
    var atEnd = pageIndex >= pageCount - 1 || total === 0;
    [btnFirst, btnPrev].forEach(function (btn) {
      if (!btn) return;
      btn.disabled = atStart;
    });
    [btnNext, btnLast].forEach(function (btn) {
      if (!btn) return;
      btn.disabled = atEnd;
    });
  }

  function renderLoadingRows() {
    var tbody = $('patcherly-errors-tbody');
    if (!tbody) return;
    if (window.PatcherlyFormat && typeof PatcherlyFormat.tableSkeletonRowsHtml === 'function') {
      tbody.innerHTML = PatcherlyFormat.tableSkeletonRowsHtml(5, 7);
      return;
    }
    tbody.innerHTML = '<tr class="patcherly-errors-loading-row"><td colspan="99" style="text-align:center;padding:20px;color:#666">'
      + '<span class="patcherly-row-busy" aria-hidden="true">…</span> Loading errors…'
      + '</td></tr>';
  }

  function setActBtnBusy(btn, busy) {
    if (!btn) return;
    btn.disabled = !!busy;
    if (busy) {
      if (!btn.getAttribute('data-busy-html')) {
        btn.setAttribute('data-busy-html', btn.innerHTML);
      }
      btn.classList.add('patcherly-icon-btn--loading', 'is-busy');
      if (window.PatcherlyFormat && PatcherlyFormat.iconHtml) {
        btn.innerHTML = PatcherlyFormat.iconHtml('loader');
      }
    } else {
      btn.classList.remove('patcherly-icon-btn--loading', 'is-busy');
      var orig = btn.getAttribute('data-busy-html');
      if (orig != null) {
        btn.innerHTML = orig;
        btn.removeAttribute('data-busy-html');
      }
    }
  }

  function renderErrorRows(items) {
    var tbody = $('patcherly-errors-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';
    if (!Array.isArray(items) || !items.length) {
      tbody.innerHTML = '<tr><td colspan="99" style="text-align:center;color:#666">No matching errors</td></tr>';
      return;
    }
    errorsById = {};
    for (var i = 0; i < items.length; i++) {
      var it = applyPendingLocalDiskSyncItem(items[i]);
      if (it && it.id) errorsById[it.id] = it;
      var tr = document.createElement('tr');
      tr.setAttribute('data-id', it.id || '');
      var tintCls = (window.PatcherlyFormat && PatcherlyFormat.errorRowTintClass)
        ? PatcherlyFormat.errorRowTintClass(it)
        : ((it.status || '').trim() === 'excluded' ? 'patcherly-errors-row--excluded' : '');
      if (tintCls) {
        tintCls.split(/\s+/).forEach(function (c) { if (c) tr.classList.add(c); });
      }
      tr.innerHTML =
        '<td class="patcherly-col-cb" style="width:28px"><input type="checkbox" class="patcherly-row-cb" /></td>' +
        '<td data-col="created">' + esc(fmtDate(it.created_at)) + '</td>' +
        '<td data-col="severity">' + severityCellHtml(it.severity) + '</td>' +
        '<td data-col="status">' + formatStatus(it) + '</td>' +
        '<td data-col="language">' + esc(it.language || it.code_language || '') + '</td>' +
        '<td data-col="message" class="patcherly-msg-cell">' + messageCellHtml(it) + '</td>' +
        '<td data-col="actions" class="patcherly-row-actions"><div class="patcherly-row-actions__buttons">' + rowActionsHtml(it) + '</div></td>';
      tbody.appendChild(tr);
    }
    applyColumnVisibility();
  }

  function resetToFirstPage() {
    listMeta.pageIndex = 0;
  }
  function isColVisible(id) { return visibleColumns.indexOf(id) !== -1; }
  function applyColumnVisibility() {
    // Every `[data-col]` th / td either renders normally or is removed
    // from the layout entirely (display:none, not visibility:hidden, so
    // the next column closes the gap). Re-runs after every render so
    // newly-injected tbody cells inherit the saved prefs.
    var nodes = document.querySelectorAll('[data-col]');
    for (var i = 0; i < nodes.length; i++) {
      var id = nodes[i].getAttribute('data-col');
      nodes[i].style.display = isColVisible(id) ? '' : 'none';
    }
  }
  function bindColumnsMenu() {
    var wrap   = document.getElementById('patcherly-columns-wrap');
    var toggle = document.getElementById('patcherly-columns-toggle');
    var menu   = document.getElementById('patcherly-columns-menu');
    if (!wrap || !toggle || !menu) return;
    // Build the menu items from COLUMNS so future columns "just work"
    // without touching the PHP.
    var items = '';
    COLUMNS.forEach(function (c) {
      if (c.required) return; // Actions column is always on
      var checked = isColVisible(c.id) ? ' checked' : '';
      items += '<label class="patcherly-columns-menu__item">'
        + '<input type="checkbox" data-col-toggle="' + esc(c.id) + '"' + checked + ' /> '
        + esc(c.label)
        + '</label>';
    });
    var legendUi = (window.PATCHERLY_FORMAT && window.PATCHERLY_FORMAT.legendUi) || {};
    var colsShowAll = legendUi.showAll || 'Show all';
    var colsReset = cfg.colsReset || 'Reset';
    items += '<div class="patcherly-columns-menu__sep"></div>'
      + '<div class="patcherly-columns-menu__actions">'
      + '<button type="button" class="button-link" data-cols-act="all">' + esc(colsShowAll) + '</button>'
      + '<button type="button" class="button-link" data-cols-act="reset">' + esc(colsReset) + '</button>'
      + '</div>';
    menu.innerHTML = items;

    function openMenu()  { menu.hidden = false; }
    function closeMenu() { menu.hidden = true; }
    toggle.addEventListener('click', function (e) {
      e.preventDefault();
      if (menu.hidden) openMenu(); else closeMenu();
    });
    menu.addEventListener('change', function (e) {
      var cb = e.target;
      if (!cb || !cb.matches || !cb.matches('input[data-col-toggle]')) return;
      var id = cb.getAttribute('data-col-toggle');
      var idx = visibleColumns.indexOf(id);
      if (cb.checked && idx === -1) visibleColumns.push(id);
      if (!cb.checked && idx !== -1) visibleColumns.splice(idx, 1);
      saveVisible(visibleColumns);
      applyColumnVisibility();
    });
    menu.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('[data-cols-act]') : null;
      if (!btn) return;
      var act = btn.getAttribute('data-cols-act');
      if (act === 'all') {
        visibleColumns = COLUMNS.map(function (c) { return c.id; });
      } else if (act === 'reset') {
        visibleColumns = COLUMNS_DEFAULT_VISIBLE.slice();
      }
      saveVisible(visibleColumns);
      // Sync the checkboxes to the new state.
      menu.querySelectorAll('input[data-col-toggle]').forEach(function (cb) {
        cb.checked = isColVisible(cb.getAttribute('data-col-toggle'));
      });
      applyColumnVisibility();
    });
    // Outside-click closes the menu.
    document.addEventListener('click', function (e) {
      if (menu.hidden) return;
      if (wrap.contains(e.target)) return;
      closeMenu();
    });
  }

  function filtersAreActive() {
    var showIgnored = $('patcherly-flt-show-ignored') && $('patcherly-flt-show-ignored').checked;
    var s = ($('patcherly-flt-status') && $('patcherly-flt-status').value) || '';
    var sev = ($('patcherly-flt-sev') && $('patcherly-flt-sev').value) || '';
    var lang = ($('patcherly-flt-lang') && $('patcherly-flt-lang').value.trim()) || '';
    return !!(showIgnored || s || sev || lang);
  }

  function showOnlyIgnoredFilterActive() {
    var el = $('patcherly-flt-show-ignored');
    return !!(el && el.checked);
  }

  function syncShowIgnoredStatusFilter() {
    var statusEl = $('patcherly-flt-status');
    if (!statusEl) return;
    if (showOnlyIgnoredFilterActive()) {
      statusEl.value = 'ignored';
      statusEl.disabled = true;
    } else {
      // Leave Status on Any — do not keep the forced `ignored` value from the
      // toggle, or the list (and the active hint) stay ignored-only after uncheck.
      if (statusEl.value === 'ignored') statusEl.value = '';
      statusEl.disabled = false;
    }
  }

  function clearErrorFilters() {
    var statusEl = $('patcherly-flt-status');
    var sevEl = $('patcherly-flt-sev');
    var langEl = $('patcherly-flt-lang');
    var ignoredEl = $('patcherly-flt-show-ignored');
    if (ignoredEl) ignoredEl.checked = false;
    if (statusEl) {
      statusEl.disabled = false;
      statusEl.value = '';
    }
    if (sevEl) sevEl.value = '';
    if (langEl) langEl.value = '';
    syncShowIgnoredStatusFilter();
    updateFiltersActiveHint();
    resetToFirstPage();
    loadErrors(false);
  }

  function updateFiltersActiveHint() {
    var hint = $('patcherly-filters-active-hint');
    if (!hint) return;
    hint.hidden = !filtersAreActive();
  }

  function bindFiltersPanel() {
    var toggle = $('patcherly-filters-toggle');
    var panel = $('patcherly-filters-panel');
    if (!toggle || !panel) return;

    function setExpanded(open) {
      panel.hidden = !open;
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggle.classList.toggle('is-open', open);
    }

    setExpanded(false);

    toggle.addEventListener('click', function (e) {
      e.preventDefault();
      setExpanded(panel.hidden);
    });

    ['patcherly-flt-status', 'patcherly-flt-sev', 'patcherly-flt-lang', 'patcherly-flt-show-ignored'].forEach(function (id) {
      var el = $(id);
      if (!el) return;
      el.addEventListener('change', function () {
        if (id === 'patcherly-flt-show-ignored') syncShowIgnoredStatusFilter();
        updateFiltersActiveHint();
      });
      if (el.tagName === 'INPUT' && el.type !== 'checkbox') {
        el.addEventListener('input', updateFiltersActiveHint);
      }
    });
    syncShowIgnoredStatusFilter();
    updateFiltersActiveHint();
  }
  // Append the shared admin AJAX nonce to a query-string URL.
  function withAdminNonce(url){
    if (!cfg.adminNonce) return url;
    return url + (url.indexOf('?') === -1 ? '?' : '&') + '_ajax_nonce=' + encodeURIComponent(cfg.adminNonce);
  }

  // Connector Status lives on the Home page; the Errors page doesn't render or init it.

  // Stale-token notice is gated on `target_status === 'removed'` from the connector-status
  // endpoint to avoid false alarms from transient 401/403s (stale nonce, WAF, etc).
  async function maybeShowStaleTokenNotice() {
    try {
      var r = await fetch(withAdminNonce((typeof ajaxurl !== 'undefined' ? ajaxurl : '') + '?action=patcherly_smart_connect'), { method: 'POST' });
      if (!r.ok) return false;
      var j = await r.json();
      var data = (j && (j.data || j)) || {};
      var dryEl = $('patcherly-dry-run-notice');
      if (dryEl) {
        dryEl.style.display = data.dry_run === true ? '' : 'none';
        var link = $('patcherly-dry-run-notice-link');
        if (link) {
          var focus = (typeof data.targets_focus_url === 'string' && data.targets_focus_url) || '';
          if (data.dry_run === true && focus) {
            link.href = focus;
            link.style.display = '';
          } else {
            link.style.display = 'none';
          }
        }
      }
      if (data.target_status === 'removed') {
        var el = $('patcherly-stale-token');
        if (el) el.style.display = '';
        return true;
      }
    } catch (_) { /* swallow - fall back to generic message */ }
    return false;
  }

  // Helpers for the status column and the expandable message column.
  function formatStatus(item){
    var status = typeof item === 'string' ? item : (item && item.status) || '';
    var row = typeof item === 'object' ? item : null;
    var html = '';
    if (window.PatcherlyFormat && PatcherlyFormat.statusBadgeHtml) {
      html = PatcherlyFormat.statusBadgeHtml(status, row);
    } else {
      html = esc(status || ' - ');
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.notPatchableBadgeHtml) {
      var np = PatcherlyFormat.notPatchableBadgeHtml(row);
      if (np) html += ' ' + np;
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.causeClassBadgeHtml) {
      var cc = PatcherlyFormat.causeClassBadgeHtml(row);
      if (cc) html += ' ' + cc;
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.patchNotNeededBadgeHtml) {
      var pnn = PatcherlyFormat.patchNotNeededBadgeHtml(row);
      if (pnn) html += ' ' + pnn;
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.badPatchBadgeHtml) {
      var bp = PatcherlyFormat.badPatchBadgeHtml(row);
      if (bp) html += ' ' + bp;
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.sourceChangedBadgeHtml) {
      var sc = PatcherlyFormat.sourceChangedBadgeHtml(row);
      if (sc) html += ' ' + sc;
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.manuallyFixedBadgeHtml) {
      var mf = PatcherlyFormat.manuallyFixedBadgeHtml(row);
      if (mf) html += ' ' + mf;
    }
    if (row && window.PatcherlyFormat && PatcherlyFormat.analysisRetryingBadgeLabel) {
      var retryLabel = PatcherlyFormat.analysisRetryingBadgeLabel(row);
      if (retryLabel) {
        var tip = String(row.analysis_reason_display || '').trim();
        var attrs = 'class="patcherly-status-badge patcherly-status-badge--info"';
        if (tip) attrs += ' title="' + esc(tip) + '"';
        html += ' <span ' + attrs + '>' + esc(retryLabel) + '</span>';
      }
    }
    return html;
  }
  function hasInFlightError(items) {
    if (window.PatcherlyFormat && PatcherlyFormat.hasInFlightError) {
      return PatcherlyFormat.hasInFlightError(items);
    }
    if (!Array.isArray(items)) return false;
    return items.some(function (it) {
      var st = (it && it.status) || '';
      return st === 'approved' || st === 'applying' || st === 'rolling_back' || st === 'pending_analysis';
    });
  }
  function needsActivePolling(items) {
    if (window.PatcherlyFormat && PatcherlyFormat.needsActivePolling) {
      return PatcherlyFormat.needsActivePolling(items);
    }
    return hasInFlightError(items);
  }
  function errorsListFingerprint(items) {
    if (!Array.isArray(items)) return '';
    return items.map(function (it) {
      it = it || {};
      return [
        it.id,
        it.status,
        it.resolution,
        it.resolution_path,
        it.ignore_reason,
        it.apply_dispatch_ok,
        it.apply_dispatch_error,
        it.apply_stalled_at,
        it.fix_cached_on_connector,
        it.target_edge_rescue_blocked,
        it.executed_at,
        it.occurrences_count,
        it.severity
      ].join('|');
    }).join(';;');
  }
  function applyPendingLocalDiskSyncItem(it) {
    if (!it || !it.id || !localDiskApplyPendingSync[it.id]) return it;
    var apiStatus = (it.status || '').trim();
    if (apiStatus === 'failed') {
      return Object.assign({}, it, {
        status: 'fixed',
        apply_dispatch_ok: true,
        apply_dispatch_error: null,
        local_disk_apply_pending_sync: true
      });
    }
    if (apiStatus === 'fixed') {
      delete localDiskApplyPendingSync[it.id];
      return Object.assign({}, it, { local_disk_apply_pending_sync: false });
    }
    return it;
  }
  function localCacheStatusRefreshHint() {
    if (window.PatcherlyFormat && PatcherlyFormat.localCacheStatusRefreshHint) {
      return PatcherlyFormat.localCacheStatusRefreshHint();
    }
    return 'The fix was applied on this site. Error status will refresh in a few moments.';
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
      showToast(localCacheStatusRefreshHint(), 'info');
    }
    refreshErrorRow(id);
  }
  function mergeErrorsById(items) {
    if (!Array.isArray(items)) return;
    for (var i = 0; i < items.length; i++) {
      var it = applyPendingLocalDiskSyncItem(items[i]);
      if (!it || !it.id) continue;
      errorsById[it.id] = it;
    }
  }
  function refreshErrorRow(id) {
    var it = errorsById[id];
    var tr = document.querySelector('#patcherly-errors-tbody tr[data-id="' + id + '"]');
    if (!it || !tr) return;
    ['patcherly-errors-row--excluded', 'patcherly-errors-row--tint-warn', 'patcherly-errors-row--tint-ok', 'patcherly-errors-row--tint-err', 'patcherly-errors-row--tint-ai'].forEach(function (c) {
      tr.classList.remove(c);
    });
    var tintCls = (window.PatcherlyFormat && PatcherlyFormat.errorRowTintClass)
      ? PatcherlyFormat.errorRowTintClass(it)
      : ((it.status || '').trim() === 'excluded' ? 'patcherly-errors-row--excluded' : '');
    if (tintCls) {
      tintCls.split(/\s+/).forEach(function (c) { if (c) tr.classList.add(c); });
    }
    var statusTd = tr.querySelector('td[data-col="status"]');
    if (statusTd) statusTd.innerHTML = formatStatus(it);
    var actionsWrap = tr.querySelector('.patcherly-row-actions__buttons');
    if (actionsWrap) actionsWrap.innerHTML = rowActionsHtml(it);
    var statusCell = tr.querySelector('[data-col="status"]');
    if (statusCell) statusCell.innerHTML = formatStatus(it);
  }
  function canRetryApply(item) {
    if (window.PatcherlyFormat && PatcherlyFormat.canRetryApply) {
      return PatcherlyFormat.canRetryApply(item);
    }
    return false;
  }
  function retryApplyActionTitle(item) {
    if (window.PatcherlyFormat && PatcherlyFormat.retryApplyActionTitle) {
      return PatcherlyFormat.retryApplyActionTitle(item);
    }
    return 'Retry Patch';
  }
  function formatApproveDispatchFeedback(item) {
    if (window.PatcherlyFormat && PatcherlyFormat.formatApproveDispatchFeedback) {
      return PatcherlyFormat.formatApproveDispatchFeedback(item);
    }
    return { level: 'success', message: 'Patch approved.' };
  }
  function managePolling(items) {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (!needsActivePolling(items) && !actionInFlight) return;
    var intervalMs = actionInFlight ? 3000 : 8000;
    pollTimer = setInterval(function () { loadErrors(true, undefined, { silent: true }); }, intervalMs);
  }
  function errorPreviewText(item) {
    if (window.PatcherlyFormat && PatcherlyFormat.errorPreviewText) {
      return PatcherlyFormat.errorPreviewText(item);
    }
    return (item && (item.log_line || item.message)) || '';
  }
  function errorFullText(item) {
    if (window.PatcherlyFormat && PatcherlyFormat.errorFullText) {
      return PatcherlyFormat.errorFullText(item);
    }
    return errorPreviewText(item);
  }
  function severityCellHtml(severity) {
    if (window.PatcherlyFormat && PatcherlyFormat.severityBadgeHtml) {
      return PatcherlyFormat.severityBadgeHtml(severity);
    }
    return esc(severity || '');
  }
  function setMsgExpanded(msgEl, expanded) {
    if (!msgEl) return;
    msgEl.classList.toggle('is-expanded', expanded);
    msgEl.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    var tr = msgEl.closest('tr');
    var errId = tr && tr.getAttribute('data-id');
    var item = (errId && errorsById[errId]) ? errorsById[errId] : {};
    var textEl = msgEl.querySelector('.patcherly-msg__text');
    if (!textEl) return;
    textEl.textContent = expanded
      ? (errorFullText(item) || errorPreviewText(item) || ' - ')
      : (errorPreviewText(item) || ' - ');
  }
  function messageCellHtml(item){
    var preview = errorPreviewText(item) || ' - ';
    return (
      '<div class="patcherly-msg" role="button" tabindex="0" aria-expanded="false"' +
        ' title="Click to expand · double-click for full view">' +
        '<span class="patcherly-msg__text">' + esc(preview) + '</span>' +
        '<span class="patcherly-msg__hint">Click to expand · double-click for modal</span>' +
      '</div>'
    );
  }

  // ── Error management actions (proxied through WP AJAX for OAuth signing) ──

  async function doErrorAction(action, id, extra){
    var fd = new FormData();
    fd.set('action', action);
    fd.set('error_id', id);
    fd.set('_ajax_nonce', cfg.adminNonce || '');
    if (extra) { Object.keys(extra).forEach(function(k){ fd.set(k, extra[k]); }); }
    var r = await fetch(ajaxurl, { method: 'POST', body: fd });
    return parseAjaxResponse(r);
  }

  // Surface an action failure next to the originating button as a brief
  // tooltip-style label. The reload happens on the next user interaction;
  // we deliberately avoid auto-reload so the operator sees what went wrong.
  function showActionFailure(btn, json, err){
    var msg = (err && err.message) || (json && json.data && (json.data.message || json.data.error)) || 'Action failed';
    try {
      btn.setAttribute('title', msg);
      var prev = btn.textContent;
      btn.textContent = '✕ ' + (msg.length > 40 ? msg.slice(0, 40) + '…' : msg);
      btn.classList.add('patcherly-action-failed');
      setTimeout(function(){
        btn.textContent = prev;
        btn.classList.remove('patcherly-action-failed');
      }, 4000);
    } catch (_) { /* DOM removed mid-flight; nothing to do */ }
  }

  // Transient bottom-right toast for action outcomes. Used where the button
  // that triggered the action is gone by the time we have a result (delete
  // removes its row, so showActionFailure's button anchor no longer exists).
  // Pass durationMs <= 0 to keep the toast until the operator dismisses it.
  function showToast(message, type, durationMs){
    try {
      var wrap = $('patcherly-toast-wrap');
      if (!wrap) {
        wrap = document.createElement('div');
        wrap.id = 'patcherly-toast-wrap';
        wrap.className = 'patcherly-toast-wrap';
        wrap.setAttribute('role', 'status');
        wrap.setAttribute('aria-live', 'polite');
        document.body.appendChild(wrap);
      }
      var el = document.createElement('div');
      var toastType = type === 'error' ? 'error'
        : (type === 'warning' ? 'warning'
          : (type === 'info' ? 'info'
            : (type === 'ai' ? 'ai' : 'success')));
      el.className = 'patcherly-toast patcherly-toast--' + toastType;
      if ((toastType === 'warning' || toastType === 'info' || toastType === 'ai') && !document.querySelector('style[data-patcherly-toast-warning]')) {
        var style = document.createElement('style');
        style.setAttribute('data-patcherly-toast-warning', '1');
        style.textContent = '.patcherly-toast--warning{background:#d97706;}'
          + '.patcherly-toast--info{background:#2563eb;}'
          + '.patcherly-toast--ai{background:#0284c7;}'
          + '.patcherly-toast__dismiss{margin-left:12px;background:transparent;border:0;color:inherit;font-size:18px;line-height:1;cursor:pointer;padding:0 4px;opacity:.85}'
          + '.patcherly-toast__dismiss:hover{opacity:1}';
        document.head.appendChild(style);
      }
      var text = document.createElement('span');
      text.className = 'patcherly-toast__text';
      text.textContent = message;
      el.appendChild(text);
      function dismissToast() {
        el.classList.remove('is-visible');
        setTimeout(function(){ if (el.parentNode) el.parentNode.removeChild(el); }, 250);
      }
      var ms = (typeof durationMs === 'number') ? durationMs : 3500;
      if (ms <= 0) {
        var dismissBtn = document.createElement('button');
        dismissBtn.type = 'button';
        dismissBtn.className = 'patcherly-toast__dismiss';
        dismissBtn.setAttribute('aria-label', 'Close');
        dismissBtn.textContent = '\u00d7';
        dismissBtn.addEventListener('click', dismissToast);
        el.appendChild(dismissBtn);
      }
      wrap.appendChild(el);
      void el.offsetWidth; // reflow so the enter transition runs
      el.classList.add('is-visible');
      if (ms > 0) {
        setTimeout(dismissToast, ms);
      }
    } catch (_) { /* non-fatal UI affordance */ }
  }

  function edgeRescueToastDuration(error) {
    var F = window.PatcherlyFormat;
    if (!F || !F.localCacheApplyFallbackHint) return undefined;
    return F.localCacheApplyFallbackHint(error) ? (F.EDGE_RESCUE_TOAST_DURATION_MS || 0) : undefined;
  }

  function updateEdgeRescueNotice(items) {
    var box = $('patcherly-edge-rescue-notice');
    var textEl = $('patcherly-edge-rescue-notice-text');
    if (!box || !textEl) return;
    var F = window.PatcherlyFormat;
    var notice = (F && F.edgeRescueNoticeFromErrors)
      ? F.edgeRescueNoticeFromErrors(items || [])
      : null;
    if (notice) {
      textEl.textContent = notice;
      box.style.display = '';
    } else {
      textEl.textContent = '';
      box.style.display = 'none';
    }
  }

  function closeErrorModal(){
    var modal = $('patcherly-error-modal');
    if (modal) modal.hidden = true;
  }
  function buildErrorModal(){
    if ($('patcherly-error-modal')) return $('patcherly-error-modal');
    var modal = document.createElement('div');
    modal.id = 'patcherly-error-modal';
    modal.className = 'patcherly-error-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.setAttribute('aria-labelledby', 'patcherly-error-modal-title');
    modal.innerHTML = ''
      + '<div class="patcherly-error-modal__backdrop" data-close="1"></div>'
      + '<div class="patcherly-error-modal__panel" tabindex="-1">'
        + '<div class="patcherly-error-modal__head">'
          + '<h3 id="patcherly-error-modal-title">Error details</h3>'
          + '<button type="button" class="button-link" data-close="1" aria-label="Close">✕</button>'
        + '</div>'
        + '<p class="patcherly-error-modal__notice" hidden></p>'
        + '<div class="patcherly-error-modal__body"><pre></pre></div>'
      + '</div>';
    document.body.appendChild(modal);
    modal.addEventListener('click', function(e){
      if (e.target && e.target.getAttribute && e.target.getAttribute('data-close') === '1') {
        closeErrorModal();
      }
    });
    document.addEventListener('keydown', function(e){
      if (e.key === 'Escape' && modal && !modal.hidden) closeErrorModal();
    });
    modal.hidden = true;
    return modal;
  }
  function openErrorModal(text, title, item){
    var modal = buildErrorModal();
    var pre = modal.querySelector('pre');
    var heading = modal.querySelector('#patcherly-error-modal-title');
    var notice = modal.querySelector('.patcherly-error-modal__notice');
    if (heading) heading.textContent = title || 'Error details';
    if (pre) pre.textContent = text || ' - ';
    if (notice) {
      var ruleLine = (
        item
        && item.status === 'excluded'
        && window.PatcherlyFormat
        && PatcherlyFormat.excludedPathRuleLine
      )
        ? PatcherlyFormat.excludedPathRuleLine(item)
        : '';
      if (ruleLine) {
        notice.textContent = ruleLine;
        notice.hidden = false;
      } else {
        notice.textContent = '';
        notice.hidden = true;
      }
    }
    modal.hidden = false;
    var panel = modal.querySelector('.patcherly-error-modal__panel');
    if (panel && panel.focus) panel.focus();
  }

  // ── Preview Fix modal ────────────────────────────────────────────────────
  // Fetches GET /v1/errors/{id}/fix via the WP proxy and renders the AI
  // comment, confidence (coloured vs the apply threshold), proposed diff
  // (with +/- line colouring), and prior-patch memory - mirroring the
  // dashboard fix-preview (dashboard-next/.../errors/page.tsx FixPreviewBody).
  // Close on Escape, click outside, or the close button. No third-party
  // modal lib - the admin-page chrome + tiny stylesheet is enough.
  function buildPreviewModal(){
    if ($('patcherly-fix-modal')) return $('patcherly-fix-modal');
    var modal = document.createElement('div');
    modal.id = 'patcherly-fix-modal';
    modal.className = 'patcherly-fix-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.setAttribute('aria-labelledby', 'patcherly-fix-modal-title');
    modal.innerHTML = ''
      + '<div class="patcherly-fix-modal__backdrop" data-close="1"></div>'
      + '<div class="patcherly-fix-modal__panel" tabindex="-1">'
        + '<div class="patcherly-fix-modal__head">'
          + '<h3 id="patcherly-fix-modal-title">Preview proposed fix</h3>'
          + '<button type="button" class="button-link" data-close="1" aria-label="Close">✕</button>'
        + '</div>'
        + '<div class="patcherly-fix-modal__body">'
          + '<p class="patcherly-fix-modal__status">Loading…</p>'
          + '<div class="patcherly-fix-modal__content" hidden></div>'
        + '</div>'
        + '<div class="patcherly-fix-modal__foot" hidden></div>'
      + '</div>';
    document.body.appendChild(modal);
    modal.addEventListener('click', function(e){
      if (e.target && e.target.getAttribute && e.target.getAttribute('data-close') === '1') {
        closePreviewModal();
        return;
      }
      var actBtn = e.target && e.target.closest ? e.target.closest('[data-preview-act]') : null;
      if (!actBtn) return;
      var previewAct = actBtn.getAttribute('data-preview-act');
      var previewId = actBtn.getAttribute('data-preview-id') || '';
      if (!previewAct || !previewId) return;
      e.preventDefault();
      closePreviewModal();
      // Prefer the live row button so the shared tbody dispatcher runs (toasts, polling, modals).
      var safeId = String(previewId).replace(/"/g, '');
      var safeAct = String(previewAct).replace(/"/g, '');
      var rowBtn = document.querySelector(
        '#patcherly-errors-tbody tr[data-id="' + safeId + '"] button[data-act="' + safeAct + '"]'
      );
      if (rowBtn) {
        rowBtn.click();
        return;
      }
      // Off-page fallback: synthetic row so the shared dispatcher can read data-id from the tr.
      var tbodyEl = $('patcherly-errors-tbody');
      if (!tbodyEl) return;
      var synthTr = document.createElement('tr');
      synthTr.setAttribute('data-id', previewId);
      synthTr.style.display = 'none';
      var synth = document.createElement('button');
      synth.type = 'button';
      synth.setAttribute('data-act', previewAct);
      synthTr.appendChild(synth);
      tbodyEl.appendChild(synthTr);
      synth.click();
      synthTr.remove();
    });
    document.addEventListener('keydown', function(e){
      if (e.key === 'Escape' && !modal.hidden) closePreviewModal();
    });
    modal.hidden = true;
    return modal;
  }
  function closePreviewModal(){
    var modal = $('patcherly-fix-modal');
    if (modal) modal.hidden = true;
  }

  /**
   * Close current fix preview, scroll/pulse the prior error row when visible,
   * then open that error's fix preview (dashboard parity).
   */
  async function openPriorErrorFromPatchMemory(priorId) {
    priorId = String(priorId || '').trim();
    if (!priorId) return;
    closePreviewModal();
    var tr = null;
    var rows = document.querySelectorAll('#patcherly-errors-tbody tr[data-id]');
    for (var ri = 0; ri < rows.length; ri++) {
      if (rows[ri].getAttribute('data-id') === priorId) {
        tr = rows[ri];
        break;
      }
    }
    if (tr) {
      try {
        tr.scrollIntoView({ behavior: 'smooth', block: 'center' });
      } catch (e) { /* ignore */ }
      tr.classList.add('patcherly-error-row-focus-pulse');
      var reduceMotion = false;
      try {
        reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      } catch (e2) { /* ignore */ }
      await new Promise(function (resolve) {
        window.setTimeout(resolve, reduceMotion ? 100 : 1000);
      });
      tr.classList.remove('patcherly-error-row-focus-pulse');
    } else {
      showToast('Prior error is not on this page - opening its fix preview.', 'info');
    }
    await openPreviewModal(priorId);
  }

  function dispositionText(key, fallback) {
    var d = (window.PATCHERLY_FORMAT && PATCHERLY_FORMAT.disposition) || {};
    var v = d[key];
    return (v != null && String(v).trim()) ? String(v) : fallback;
  }

  // ── Reject patch modal (chained resolution - close without choice = no API call) ──
  var rejectPatchModalResolver = null;

  function buildRejectPatchModal(){
    if ($('patcherly-reject-modal')) return $('patcherly-reject-modal');
    var modal = document.createElement('div');
    modal.id = 'patcherly-reject-modal';
    modal.className = 'patcherly-fix-modal patcherly-reject-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.setAttribute('aria-labelledby', 'patcherly-reject-modal-title');
    modal.innerHTML = ''
      + '<div class="patcherly-fix-modal__backdrop" data-close="1"></div>'
      + '<div class="patcherly-fix-modal__panel" tabindex="-1">'
        + '<div class="patcherly-fix-modal__head">'
          + '<h3 id="patcherly-reject-modal-title">' + escFixHtml(dispositionText('reject_title', 'Reject patch')) + '</h3>'
          + '<button type="button" class="button-link" data-close="1" aria-label="' + escFixHtml(dispositionText('close', 'Close')) + '">&times;</button>'
        + '</div>'
        + '<div class="patcherly-fix-modal__body">'
          + '<p class="patcherly-reject-modal__lead">' + escFixHtml(dispositionText('reject_lead', 'How did you want to close this error? Your choice is recorded for metrics.')) + '</p>'
          + '<div class="patcherly-reject-modal__step" data-step="root">'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-choice="manual">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_fixed_myself', 'I fixed it myself')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_fixed_myself_desc', 'You resolved this without applying the AI patch through Patcherly.')) + '</span>'
            + '</button>'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-choice="patch_wrong">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_patch_wrong', 'The patch is wrong')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_patch_wrong_desc', 'Keep on the Errors list as Analyzed with a Bad patch badge. Approve stays hidden until you Re-analyze.')) + '</span>'
            + '</button>'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-choice="analysis_wrong">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_analysis_wrong', 'The analysis is wrong')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_analysis_wrong_desc', 'Root cause looks wrong. Keep as Analyzed with Bad patch; Re-analyze when ready.')) + '</span>'
            + '</button>'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-choice="both_wrong">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_both_wrong', 'Both are wrong')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_both_wrong_desc', 'Both the diagnosis and the patch are wrong. Keep as Analyzed with Bad patch; Re-analyze when ready.')) + '</span>'
            + '</button>'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-choice="not_needed">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_not_needed', 'I don\u2019t want or need to fix this')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_not_needed_desc', 'Close without fixing - moved to the ignored list with a Patch not needed badge.')) + '</span>'
            + '</button>'
          + '</div>'
          + '<div class="patcherly-reject-modal__step" data-step="manual" hidden>'
            + '<p class="patcherly-reject-modal__sublead">' + escFixHtml(dispositionText('reject_manual_sublead', 'How did you fix it?')) + '</p>'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-resolution="manual_suggestion">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_manual_suggestion', 'Used Patcherly fix suggestion')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_manual_suggestion_desc', 'You applied or recreated the suggested fix yourself.')) + '</span>'
            + '</button>'
            + '<button type="button" class="button patcherly-reject-modal__choice" data-resolution="manual_own">'
              + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_manual_own', 'My own code')) + '</span>'
              + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_manual_own_desc', 'You patched it with your own approach, not the AI suggestion.')) + '</span>'
            + '</button>'
            + '<button type="button" class="button button-link patcherly-reject-modal__back" data-back="1">' + escFixHtml(dispositionText('reject_back', 'Back')) + '</button>'
          + '</div>'
        + '</div>'
      + '</div>';
    document.body.appendChild(modal);
    modal.addEventListener('click', function(e){
      var t = e.target;
      if (t && t.getAttribute && t.getAttribute('data-close') === '1') {
        closeRejectPatchModal(null);
        return;
      }
      if (t && t.getAttribute && t.getAttribute('data-back') === '1') {
        showRejectPatchStep('root');
        return;
      }
      var choiceBtn = t && t.closest ? t.closest('.patcherly-reject-modal__choice') : null;
      if (!choiceBtn) return;
      if (choiceBtn.getAttribute('data-choice') === 'manual') {
        showRejectPatchStep('manual');
        return;
      }
      if (choiceBtn.getAttribute('data-choice') === 'not_needed') {
        closeRejectPatchModal('not_needed');
        return;
      }
      if (choiceBtn.getAttribute('data-choice') === 'patch_wrong') {
        closeRejectPatchModal('patch_wrong');
        return;
      }
      if (choiceBtn.getAttribute('data-choice') === 'analysis_wrong') {
        closeRejectPatchModal('analysis_wrong');
        return;
      }
      if (choiceBtn.getAttribute('data-choice') === 'both_wrong') {
        closeRejectPatchModal('both_wrong');
        return;
      }
      var resolution = choiceBtn.getAttribute('data-resolution');
      if (resolution) closeRejectPatchModal(resolution);
    });
    document.addEventListener('keydown', function rejectPatchEsc(e){
      var m = $('patcherly-reject-modal');
      if (e.key === 'Escape' && m && !m.hidden) closeRejectPatchModal(null);
    });
    modal.hidden = true;
    return modal;
  }

  function showRejectPatchStep(step){
    var modal = buildRejectPatchModal();
    var root = modal.querySelector('[data-step="root"]');
    var manual = modal.querySelector('[data-step="manual"]');
    if (root) root.hidden = step !== 'root';
    if (manual) manual.hidden = step !== 'manual';
  }

  function closeRejectPatchModal(resolution){
    var modal = $('patcherly-reject-modal');
    if (modal) modal.hidden = true;
    showRejectPatchStep('root');
    if (rejectPatchModalResolver) {
      var resolve = rejectPatchModalResolver;
      rejectPatchModalResolver = null;
      resolve(resolution);
    }
  }

  function openRejectPatchModal(){
    return new Promise(function(resolve){
      rejectPatchModalResolver = resolve;
      var modal = buildRejectPatchModal();
      showRejectPatchStep('root');
      modal.hidden = false;
      var panel = modal.querySelector('.patcherly-fix-modal__panel');
      if (panel && panel.focus) panel.focus();
    });
  }

  // ── Mark as manually patched modal (2-choice resolution - close without choice = no API call) ──
  var markFixedModalResolver = null;

  function buildMarkFixedModal(){
    if ($('patcherly-mark-fixed-modal')) return $('patcherly-mark-fixed-modal');
    var modal = document.createElement('div');
    modal.id = 'patcherly-mark-fixed-modal';
    modal.className = 'patcherly-fix-modal patcherly-mark-fixed-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.setAttribute('aria-labelledby', 'patcherly-mark-fixed-modal-title');
    modal.innerHTML = ''
      + '<div class="patcherly-fix-modal__backdrop" data-close="1"></div>'
      + '<div class="patcherly-fix-modal__panel" tabindex="-1">'
        + '<div class="patcherly-fix-modal__head">'
          + '<h3 id="patcherly-mark-fixed-modal-title">' + escFixHtml(dispositionText('mark_fixed_title', 'Mark as manually patched')) + '</h3>'
          + '<button type="button" class="button-link" data-close="1" aria-label="' + escFixHtml(dispositionText('close', 'Close')) + '">&times;</button>'
        + '</div>'
        + '<div class="patcherly-fix-modal__body">'
          + '<p class="patcherly-reject-modal__lead">' + escFixHtml(dispositionText('mark_fixed_lead', 'Confirm this error is resolved without another apply attempt.')) + '</p>'
          + '<button type="button" class="button patcherly-reject-modal__choice" data-resolution="manual_suggestion">'
            + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_manual_suggestion', 'Used Patcherly fix suggestion')) + '</span>'
            + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_manual_suggestion_desc', 'You applied or recreated the suggested fix yourself.')) + '</span>'
          + '</button>'
          + '<button type="button" class="button patcherly-reject-modal__choice" data-resolution="manual_own">'
            + '<span class="patcherly-reject-modal__choice-label">' + escFixHtml(dispositionText('reject_manual_own', 'My own code')) + '</span>'
            + '<span class="patcherly-reject-modal__choice-desc">' + escFixHtml(dispositionText('reject_manual_own_desc', 'You patched it with your own approach, not the AI suggestion.')) + '</span>'
          + '</button>'
        + '</div>'
      + '</div>';
    document.body.appendChild(modal);
    modal.addEventListener('click', function(e){
      var t = e.target;
      if (t && t.getAttribute && t.getAttribute('data-close') === '1') {
        closeMarkFixedModal(null);
        return;
      }
      var choiceBtn = t && t.closest ? t.closest('.patcherly-reject-modal__choice') : null;
      if (!choiceBtn) return;
      var resolution = choiceBtn.getAttribute('data-resolution');
      if (resolution) closeMarkFixedModal(resolution);
    });
    document.addEventListener('keydown', function markFixedEsc(e){
      var m = $('patcherly-mark-fixed-modal');
      if (e.key === 'Escape' && m && !m.hidden) closeMarkFixedModal(null);
    });
    modal.hidden = true;
    return modal;
  }

  function closeMarkFixedModal(resolution){
    var modal = $('patcherly-mark-fixed-modal');
    if (modal) modal.hidden = true;
    if (markFixedModalResolver) {
      var resolve = markFixedModalResolver;
      markFixedModalResolver = null;
      resolve(resolution);
    }
  }

  function openMarkFixedModal(){
    return new Promise(function(resolve){
      markFixedModalResolver = resolve;
      var modal = buildMarkFixedModal();
      modal.hidden = false;
      var panel = modal.querySelector('.patcherly-fix-modal__panel');
      if (panel && panel.focus) panel.focus();
    });
  }

  // Escape HTML for safe innerHTML composition (mirrors escHtml in format lib).
  function escFixHtml(s){
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  // Tiny MD subset for AI explanations (dashboard sanitizeHtml.formatAiExplanationHtml twin).
  // Build HTML from tokens then inject — never escFixHtml the finished HTML blob.
  function inlineMdToHtml(text){
    var out = escFixHtml(text);
    out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    out = out.replace(/`([^`]+)`/g, '<code>$1</code>');
    out = out.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    return out;
  }
  function formatAiExplanationHtml(md){
    if (!md || !String(md).trim()) return '';
    var src = String(md).replace(/\r\n/g, '\n').trim();
    var fence = src.match(/^```(?:\w+)?\n([\s\S]*?)\n```$/);
    if (fence) src = fence[1].trim();
    var lines = src.split('\n');
    var parts = [];
    var i = 0;
    while (i < lines.length) {
      var line = lines[i];
      var h2 = line.match(/^##\s+(.+)$/);
      var h3 = line.match(/^###\s+(.+)$/);
      if (h2) { parts.push('<h2>' + inlineMdToHtml(h2[1].trim()) + '</h2>'); i += 1; continue; }
      if (h3) { parts.push('<h3>' + inlineMdToHtml(h3[1].trim()) + '</h3>'); i += 1; continue; }
      if (/^\s*[-*]\s+/.test(line)) {
        var ul = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          ul.push('<li>' + inlineMdToHtml(lines[i].replace(/^\s*[-*]\s+/, '')) + '</li>');
          i += 1;
        }
        parts.push('<ul>' + ul.join('') + '</ul>');
        continue;
      }
      if (/^\s*\d+\.\s+/.test(line)) {
        var ol = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          ol.push('<li>' + inlineMdToHtml(lines[i].replace(/^\s*\d+\.\s+/, '')) + '</li>');
          i += 1;
        }
        parts.push('<ol>' + ol.join('') + '</ol>');
        continue;
      }
      if (!line.trim()) { i += 1; continue; }
      var para = [];
      while (i < lines.length && lines[i].trim() && !/^#{2,3}\s/.test(lines[i])
        && !/^\s*[-*]\s+/.test(lines[i]) && !/^\s*\d+\.\s+/.test(lines[i])) {
        para.push(lines[i]);
        i += 1;
      }
      parts.push('<p>' + inlineMdToHtml(para.join(' ')) + '</p>');
    }
    return parts.join('');
  }
  // Render a unified diff with +/- line colouring; plain <pre> fallback.
  function renderDiffHtml(text){
    var lines = String(text).split('\n');
    var looksDiff = lines.some(function(l){
      return l.charAt(0) === '+' || l.charAt(0) === '-' || l.indexOf('@@') === 0 || l.indexOf('diff ') === 0;
    });
    if (!looksDiff) {
      return '<pre class="patcherly-fix-modal__diff">' + escFixHtml(text) + '</pre>';
    }
    var out = '';
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      var cls = 'patcherly-diff__ctx';
      if ((line.charAt(0) === '+' && line.indexOf('+++') !== 0)) cls = 'patcherly-diff__add';
      else if ((line.charAt(0) === '-' && line.indexOf('---') !== 0)) cls = 'patcherly-diff__del';
      else if (line.indexOf('@@') === 0 || line.indexOf('diff ') === 0 || line.indexOf('index ') === 0
        || line.indexOf('+++') === 0 || line.indexOf('---') === 0) cls = 'patcherly-diff__meta';
      out += '<div class="' + cls + '">' + escFixHtml(line || ' ') + '</div>';
    }
    return '<pre class="patcherly-fix-modal__diff patcherly-fix-modal__diff--colored">' + out + '</pre>';
  }

  async function openPreviewModal(id){
    var modal = buildPreviewModal();
    var statusEl  = modal.querySelector('.patcherly-fix-modal__status');
    var contentEl = modal.querySelector('.patcherly-fix-modal__content');
    var footEl    = modal.querySelector('.patcherly-fix-modal__foot');
    statusEl.textContent = 'Loading…';
    statusEl.hidden = false;
    contentEl.hidden = true;
    contentEl.innerHTML = '';
    if (footEl) {
      footEl.hidden = true;
      footEl.innerHTML = '';
    }
    modal.hidden = false;
    var panel = modal.querySelector('.patcherly-fix-modal__panel');
    if (panel && panel.focus) panel.focus();
    var F = window.PatcherlyFormat || {};
    try {
      var j = await doErrorAction('patcherly_error_preview_fix', id);
      // j.data.fix is the upstream AnalysisResult: { fix, explanation,
      // confidence, error_type, patch:{patch,files_affected,lines_changed},
      // similar_failed_patch_found, failed_patch_info }.
      var fix = j && j.data && j.data.fix ? j.data.fix : null;
      var previewRowEarly = errorsById[id] || {};
      if (!fix || typeof fix !== 'object') {
        statusEl.textContent = (F.fixPreviewEmptyStateMessage
          ? F.fixPreviewEmptyStateMessage(previewRowEarly)
          : 'No proposed fix payload was returned.');
        return;
      }
      var patchObj = fix.patch && typeof fix.patch === 'object' ? fix.patch : null;
      var diffText = (patchObj && patchObj.patch) || fix.diff || fix.proposed_fix || fix.suggestion || fix.fix || '';
      var html = '';

      // Meta row: error type + coloured confidence.
      var metaBits = '';
      if (fix.error_type) {
        metaBits += '<span class="patcherly-fix-meta__item"><span class="patcherly-fix-meta__label">Error type</span> '
          + escFixHtml(fix.error_type) + '</span>';
      }
      // Concluded no-draft dispositions: hide confidence (no meaningful patch score).
      var previewRow = errorsById[id] || {};
      var showConfidence = !(F.hasConcludedNoDraftDisposition
        ? F.hasConcludedNoDraftDisposition(previewRow)
        : (F.isNotPatchableError && F.isNotPatchableError(previewRow)));
      if (showConfidence && fix.confidence !== null && fix.confidence !== undefined && F.confidenceTone) {
        var tone = F.confidenceTone(fix.confidence);
        var pct = F.formatConfidencePercent(fix.confidence);
        if (tone) {
          metaBits += '<span class="patcherly-fix-meta__item"><span class="patcherly-fix-meta__label">AI confidence</span> '
            + '<span class="patcherly-conf patcherly-conf--' + tone + '">' + escFixHtml(pct) + '</span></span>';
        }
      }
      if (metaBits) html += '<div class="patcherly-fix-meta">' + metaBits + '</div>';

      // AI comment (explanation) — structured MD when present; never escFixHtml the HTML.
      if (fix.explanation) {
        html += '<div class="patcherly-fix-section">'
          + '<p class="patcherly-fix-section__label">AI comment</p>'
          + '<div class="patcherly-fix-comment patcherly-fix-comment--md">'
          + formatAiExplanationHtml(fix.explanation)
          + '</div>'
          + '</div>';
      }

      // Proposed diff + files/lines summary.
      if (diffText) {
        var summary = '';
        var files = patchObj && Array.isArray(patchObj.files_affected) ? patchObj.files_affected : [];
        var linesChanged = patchObj && typeof patchObj.lines_changed === 'number' ? patchObj.lines_changed : 0;
        if (files.length) summary += files.length + (files.length === 1 ? ' file' : ' files');
        if (linesChanged > 0) summary += (summary ? ' · ' : '') + linesChanged + (linesChanged === 1 ? ' line' : ' lines') + ' changed';
        html += '<div class="patcherly-fix-section">'
          + '<div class="patcherly-fix-section__head">'
            + '<p class="patcherly-fix-section__label">Proposed diff</p>'
            + (summary ? '<span class="patcherly-fix-section__meta">' + escFixHtml(summary) + '</span>' : '')
          + '</div>';
        if (files.length) {
          html += '<ul class="patcherly-fix-files">';
          for (var fi = 0; fi < files.length; fi++) {
            html += '<li>' + escFixHtml(files[fi]) + '</li>';
          }
          html += '</ul>';
        }
        html += renderDiffHtml(diffText) + '</div>';
      }

      // Prior-patch memory (why the AI avoided a known-bad patch).
      if (fix.similar_failed_patch_found && fix.failed_patch_info && typeof fix.failed_patch_info === 'object') {
        var fp = fix.failed_patch_info;
        var rows = '';
        if (fp.error_id) {
          rows += '<dt>Prior error</dt><dd>'
            + '<button type="button" class="button-link patcherly-prior-error-link" data-prior-error-id="'
            + escFixHtml(String(fp.error_id)) + '">'
            + escFixHtml(String(fp.error_id)) + '</button></dd>';
        }
        if (fp.file_path)      rows += '<dt>File</dt><dd>' + escFixHtml(fp.file_path) + '</dd>';
        if (fp.failure_reason) rows += '<dt>Why it failed</dt><dd>' + escFixHtml(fp.failure_reason) + '</dd>';
        if (fp.failed_at)      rows += '<dt>When</dt><dd>' + escFixHtml(F.formatDateTimeIso ? F.formatDateTimeIso(fp.failed_at) : fp.failed_at) + '</dd>';
        html += '<div class="patcherly-fix-section">'
          + '<p class="patcherly-fix-section__label">Patch memory used</p>'
          + '<div class="patcherly-fix-memory">'
            + '<p>A similar prior patch on your site failed, so the AI was asked to avoid repeating it.</p>'
            + (rows ? '<dl>' + rows + '</dl>' : '')
          + '</div>'
          + '</div>';
      }

      if (!html) {
        statusEl.textContent = (F.fixPreviewEmptyStateMessage
          ? F.fixPreviewEmptyStateMessage(previewRow)
          : 'No proposed fix payload was returned.');
        return;
      }
      contentEl.innerHTML = html;
      contentEl.hidden = false;
      statusEl.hidden = true;
      // Footer actions - parity with dashboard Error Analysis & Patch modal.
      if (footEl) {
        var row = errorsById[id] || {};
        var footHtml = '';
        var canApprove = F.canShowApproveFixAction
          ? F.canShowApproveFixAction(row)
          : (F.isPatchReadyStatus && F.isPatchReadyStatus(row.status));
        var canMark = F.canMarkFixedManually ? F.canMarkFixedManually(row) : false;
        if (canApprove && cfg.termsAiFixesUrl) {
          contentEl.insertAdjacentHTML('beforeend', '<p class="description patcherly-fix-modal__terms">'
            + esc(cfg.applyTermsNote || 'AI fixes can be wrong. Applying this patch is your decision, so review it first.')
            + ' <a href="' + esc(cfg.termsAiFixesUrl) + '" target="_blank" rel="noopener noreferrer">'
            + esc(cfg.termsLabel || 'Terms') + '</a></p>');
        }
        if (canApprove) {
          footHtml += '<button type="button" class="button patcherly-fix-modal__btn patcherly-fix-modal__btn--success" data-preview-act="approve_fix" data-preview-id="'
            + esc(id) + '">'
            + (F.iconHtml ? F.iconHtml('check') : '')
            + ' Apply patch</button>';
        }
        var canReject = F.canShowRejectPatchAction
          ? F.canShowRejectPatchAction(row.status)
          : false;
        if (canReject && !row.suspicious) {
          footHtml += '<button type="button" class="button patcherly-fix-modal__btn patcherly-fix-modal__btn--danger" data-preview-act="reject_patch" data-preview-id="'
            + esc(id) + '">'
            + (F.iconHtml ? F.iconHtml('x') : '')
            + ' Reject patch</button>';
        }
        if (canMark) {
          footHtml += '<button type="button" class="button patcherly-fix-modal__btn patcherly-fix-modal__btn--warning" data-preview-act="mark_fixed" data-preview-id="'
            + esc(id) + '">'
            + (F.iconHtml ? F.iconHtml('hand') : '')
            + ' '
            + (F.getMarkFixedActionLabel ? F.getMarkFixedActionLabel() : 'Mark as manually patched')
            + '</button>';
        }
        footHtml += '<button type="button" class="button" data-close="1">Close</button>';
        footEl.innerHTML = footHtml;
        footEl.hidden = false;
      }
      var priorBtn = contentEl.querySelector('[data-prior-error-id]');
      if (priorBtn) {
        priorBtn.addEventListener('click', function (ev) {
          ev.preventDefault();
          var priorId = priorBtn.getAttribute('data-prior-error-id');
          if (!priorId) return;
          void openPriorErrorFromPatchMemory(priorId);
        });
      }
      if (j && j.data && j.data.fix_cached_on_connector) {
        if (errorsById[id]) {
          errorsById[id].fix_cached_on_connector = true;
        }
        updateEdgeRescueNotice(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
        refreshErrorRow(id);
        showToast('Fix saved on this site.', 'info');
      }
    } catch (err) {
      statusEl.textContent = 'Could not load preview: ' + (err && err.message ? err.message : 'unknown error');
    }
  }

  async function loadErrors(force, pageOverride, opts){
    opts = opts || {};
    var silent = Boolean(opts.silent);
    var msg = $('patcherly-list-msg'); var tbody = $('patcherly-errors-tbody');
    if (typeof pageOverride === 'number') {
      listMeta.pageIndex = pageOverride;
    }
    // wp_localize_script stringifies booleans ("1"/""); treat any falsy as disconnected.
    if (!cfg.oauthConnected) {
      setText(msg, '');
      if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#666"> - </td></tr>';
      renderPagination({ total: 0, offset: 0, limit: getPageSize(), pageIndex: 0 });
      managePolling([]);
      updateEdgeRescueNotice([]);
      lastListFingerprint = '';
      return;
    }
    if(!cfg.url){ setText(msg,'Missing Patcherly URL'); return; }
    if (!silent) {
      setText(msg,'Loading…');
      renderLoadingRows();
      applyColumnVisibility();
    }
    try{
      var pageSize = getPageSize();
      listMeta.limit = pageSize;
      listMeta.pageIndex = clampPageIndex(listMeta.pageIndex, listMeta.total || 0, pageSize);
      var offset = listMeta.pageIndex * pageSize;
      listMeta.offset = offset;

      var s   = ($('patcherly-flt-status') && $('patcherly-flt-status').value) || '';
      var showIgnored = showOnlyIgnoredFilterActive();
      if (showIgnored) s = 'ignored';
      var sev = ($('patcherly-flt-sev')    && $('patcherly-flt-sev').value)    || '';
      var lang = ($('patcherly-flt-lang')  && $('patcherly-flt-lang').value)   || '';
      // Always bypass the PHP list transient on the Errors admin page so status
      // matches the dashboard (especially applying → fixed after smoke tests).
      var ttlToUse = 0;
      var fd = new FormData();
      fd.set('action', 'patcherly_errors_list');
      if (s) fd.set('status', s);
      if (sev) fd.set('severity', sev);
      if (lang) fd.set('language', lang);
      fd.set('limit', String(pageSize));
      fd.set('offset', String(offset));
      fd.set('ttl', ttlToUse > 0 ? String(ttlToUse) : '0');
      fd.set('_ajax_nonce', cfg.adminNonce || '');
      var r = await fetch((typeof ajaxurl !== 'undefined' ? ajaxurl : ''), {
        method: 'POST',
        body: fd,
        credentials: 'same-origin'
      });
      var payload = await parseAjaxResponse(r);
      var items = [];
      var total = 0;
      var respOffset = offset;
      var respLimit = pageSize;
      if (payload && Array.isArray(payload.items)) {
        items = payload.items;
        total = typeof payload.total === 'number' ? payload.total : items.length;
        respOffset = typeof payload.offset === 'number' ? payload.offset : offset;
        respLimit = typeof payload.limit === 'number' ? payload.limit : pageSize;
      } else if (Array.isArray(payload)) {
        items = payload;
        total = items.length;
      }
      var prevTotal = listMeta.total;
      var prevOffset = listMeta.offset;
      var prevLimit = listMeta.limit;
      listMeta.total = total;
      listMeta.offset = respOffset;
      listMeta.limit = respLimit;
      listMeta.pageIndex = respLimit > 0 ? Math.floor(respOffset / respLimit) : 0;
      listMeta.pageIndex = clampPageIndex(listMeta.pageIndex, total, respLimit);

      var fingerprint = errorsListFingerprint(items);
      var metaChanged = prevTotal !== total || prevOffset !== respOffset || prevLimit !== respLimit;
      var shouldRedraw = !silent || fingerprint !== lastListFingerprint || metaChanged;
      if (shouldRedraw) {
        renderErrorRows(items);
        lastListFingerprint = fingerprint;
      } else {
        items.forEach(function (it) {
          if (!it || !it.id) return;
          var prev = errorsById[it.id];
          if (prev && String(prev.status || '') !== String(it.status || '')) {
            errorsById[it.id] = applyPendingLocalDiskSyncItem(it);
            refreshErrorRow(it.id);
          }
        });
        mergeErrorsById(items);
      }
      renderPagination(listMeta);
      updateEdgeRescueNotice(items);
      if (shouldRedraw) {
        setText(msg, total ? ('Loaded ' + items.length + ' of ' + total) : 'Loaded 0');
      }
      managePolling(items);

      if (!items.length && total > 0 && listMeta.pageIndex > 0) {
        listMeta.pageIndex = listMeta.pageIndex - 1;
        return loadErrors(force, listMeta.pageIndex, opts);
      }
    }catch(e){
      var displayMsg = (e && e.message) ? e.message : 'Failed to load errors';
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="99" style="text-align:center;color:#b32d2e">'
          + esc(displayMsg)
          + '</td></tr>';
      }
      renderPagination({ total: 0, offset: 0, limit: getPageSize(), pageIndex: 0 });
      managePolling([]);
      updateEdgeRescueNotice([]);
      if (e && e.message) {
        // 401/403 → ask the API why. If `target_status === 'removed'` the
        // PHP-rendered banner at the top of the page is unhidden; any other
        // cause (stale nonce, transient WAF, PHP-FPM reboot) gets a
        // contextual inline message instead of a misleading "site removed"
        // banner.
        if (e.message.indexOf('401') !== -1 || e.message.indexOf('403') !== -1) {
          maybeShowStaleTokenNotice().then(function(shown){
            if (shown) {
              setText(msg, '');
            } else {
              setText(msg, 'Patcherly rejected the request - reload this page and try again.');
            }
          });
          return;
        }
        if (isApiDownStatus(e.httpStatus) || isApiDownPayload(e.payload) || e.message === apiDownMessage()) {
          setText(msg, apiDownMessage());
          return;
        }
        if (e.message.indexOf('Failed to fetch') !== -1 || e.message.indexOf('NetworkError') !== -1) {
          setText(msg, apiDownMessage());
          return;
        }
      }
      setText(msg, 'Failed: ' + displayMsg);
    }
  }

  // Per-status icon-button set, mirroring the dashboard Errors table.
  // Glyphs/colours live in patcherly-format.js; canonical verbs flow through `data-act`.
  function iconBtn(opts){
    if (window.PatcherlyFormat && PatcherlyFormat.iconButtonHtml) {
      return PatcherlyFormat.iconButtonHtml(opts);
    }
    return '<button type="button" class="button-link" data-act="' + esc(opts.act) + '" title="' + esc(opts.title) + '">' + esc(opts.title) + '</button>';
  }
  function busyIcon(title, variant){
    if (window.PatcherlyFormat && PatcherlyFormat.iconButtonHtml) {
      return PatcherlyFormat.iconButtonHtml({ busy: true, title: title, variant: variant || 'success' });
    }
    return '<span class="patcherly-row-busy" aria-label="' + esc(title) + '" title="' + esc(title) + '">…</span>';
  }
  function waitingIcon(title){
    if (window.PatcherlyFormat && PatcherlyFormat.waitingIcon) {
      return PatcherlyFormat.waitingIcon(title);
    }
    return busyIcon(title, 'success');
  }
  function rowActionsHtml(it){
    var st = it.status || '';
    var topHtml = '';
    var bottomHtml = '';
    var quotaExhausted = !!window.PatcherlyFixesQuotaExhausted;
    var quotaTitle = quotaExhausted
      ? (window.PatcherlyFixesQuotaLifetime
        ? 'Complimentary AI fix used — upgrade on the Patcherly dashboard'
        : 'Analysis quota reached')
      : '';
    // Top row - match dashboard errors/page.tsx: analyze → preview → approve → reject → retry → rollback.
    if (st === 'pending_analysis') {
      if (it.analysis_retry_scheduled) {
        var retryTitle = (window.PatcherlyFormat && PatcherlyFormat.analysisRetryOverdueHint && PatcherlyFormat.analysisRetryOverdueHint(it))
          || ((window.PatcherlyFormat && PatcherlyFormat.analysisRetryingBadgeLabel)
          ? (PatcherlyFormat.analysisRetryingBadgeLabel(it) || 'Retrying analysis')
          : 'Retrying analysis');
        topHtml += busyIcon(retryTitle, 'ai');
      } else topHtml += busyIcon('Pending analysis', 'ai');
    }
    if (st === 'pending') {
      topHtml += iconBtn({
        act: 'analyze',
        title: quotaExhausted ? quotaTitle : 'Analyze with AI',
        icon: 'brain',
        variant: 'ai',
        disabled: quotaExhausted
      });
    }
    if (
      window.PatcherlyFormat &&
      PatcherlyFormat.canShowReAnalyzeAction &&
      PatcherlyFormat.canShowReAnalyzeAction(it)
    ) {
      topHtml += iconBtn({
        act: 'retry_analysis',
        title: (PatcherlyFormat.reAnalyzeActionTitle
          ? PatcherlyFormat.reAnalyzeActionTitle(it)
          : (st === 'analyzed' ? 'Re-analyze' : 'Retry analysis')),
        icon: 'brain',
        variant: 'ai'
      });
    } else if (
      !(window.PatcherlyFormat && PatcherlyFormat.canShowReAnalyzeAction) &&
      st === 'analysis_failed'
    ) {
      topHtml += iconBtn({
        act: 'retry_analysis',
        title: 'Retry analysis',
        icon: 'brain',
        variant: 'ai'
      });
    }
    if (window.PatcherlyFormat && PatcherlyFormat.canShowFixPreviewForError && PatcherlyFormat.canShowFixPreviewForError(it)) {
      topHtml += iconBtn({ act: 'preview_fix', title: 'Preview patch', icon: 'eye', variant: 'ai' });
    }
    if (
      window.PatcherlyFormat &&
      PatcherlyFormat.canShowApproveFixAction &&
      PatcherlyFormat.canShowApproveFixAction(it)
    ) {
      topHtml += iconBtn({
        act: 'approve_fix',
        title: quotaExhausted ? quotaTitle : 'Approve patch',
        icon: 'check',
        variant: 'success',
        disabled: quotaExhausted
      });
    } else if (
      window.PatcherlyFormat &&
      !PatcherlyFormat.canShowApproveFixAction &&
      PatcherlyFormat.isPatchReadyStatus &&
      PatcherlyFormat.isPatchReadyStatus(st)
    ) {
      topHtml += iconBtn({
        act: 'approve_fix',
        title: quotaExhausted ? quotaTitle : 'Approve patch',
        icon: 'check',
        variant: 'success',
        disabled: quotaExhausted
      });
    }
    // Reject stays beside Approve (dashboard parity - not after Retry).
    if (window.PatcherlyFormat && PatcherlyFormat.canShowRejectPatchAction && PatcherlyFormat.canShowRejectPatchAction(st)) {
      topHtml += iconBtn({
        act: 'reject_patch',
        title: PatcherlyFormat.getRejectPatchActionLabel
          ? PatcherlyFormat.getRejectPatchActionLabel(st)
          : 'Reject patch',
        icon: 'x',
        variant: 'danger'
      });
    }
    if (st === 'applying') {
      var applyingBusy =
        window.PatcherlyFormat &&
        PatcherlyFormat.isAwaitingPrMerge &&
        PatcherlyFormat.isAwaitingPrMerge(it)
          ? 'Awaiting PR merge'
          : 'Applying';
      topHtml += busyIcon(applyingBusy, 'success');
    }
    else if (window.PatcherlyFormat && PatcherlyFormat.showWaitingForConnector && PatcherlyFormat.showWaitingForConnector(it)) {
      topHtml += waitingIcon('Waiting for connector to fetch and apply the fix');
    }
    if (canRetryApply(it)) {
      topHtml += iconBtn({
        act: 'retry_apply',
        title: quotaExhausted ? quotaTitle : retryApplyActionTitle(it),
        icon: 'shield',
        variant: 'success',
        disabled: quotaExhausted
      });
    }
    if (st === 'rolling_back') topHtml += busyIcon('Rolling back', 'warning');
    if (window.PatcherlyFormat && PatcherlyFormat.canRollbackFix && PatcherlyFormat.canRollbackFix(it)) {
      topHtml += iconBtn({ act: 'rollback', title: 'Rollback patch', icon: 'rotateCcw', variant: 'warning' });
    }
    // Bottom row - manual resolution / hide / remove (dashboard: mark fixed → ignore → delete).
    if (window.PatcherlyFormat && PatcherlyFormat.canMarkFixedManually && PatcherlyFormat.canMarkFixedManually(it)) {
      bottomHtml += iconBtn({
        act: 'mark_fixed',
        title: (PatcherlyFormat.getMarkFixedActionLabel
          ? PatcherlyFormat.getMarkFixedActionLabel()
          : 'Mark as manually patched'),
        icon: 'hand',
        variant: 'warning'
      });
    }
    var statusFilter = ($('patcherly-flt-status') && $('patcherly-flt-status').value) || '';
    var viewingIgnored = statusFilter === 'ignored' || showOnlyIgnoredFilterActive();
    if (st === 'ignored' && viewingIgnored) {
      bottomHtml += iconBtn({ act: 'restore', title: 'Unignore', icon: 'x', variant: 'success' });
    }
    if (window.PatcherlyFormat && PatcherlyFormat.canShowIgnoreAction && PatcherlyFormat.canShowIgnoreAction(st)) {
      bottomHtml += iconBtn({ act: 'ignore', title: 'Hide Error & Ignore', icon: 'x', variant: 'muted' });
    }
    if (window.PatcherlyFormat && PatcherlyFormat.canDeleteError && PatcherlyFormat.canDeleteError(it)) {
      bottomHtml += iconBtn({ act: 'delete', title: 'Delete', icon: 'trash', variant: 'danger' });
    }
    // Detail & history — deep-link to dashboard Errors (same ?error=&view=history as notifications).
    var errId = it.id || it.error_id || '';
    var dashBase = (cfg.dashboardUrl || '').replace(/\/+$/, '');
    if (errId && dashBase) {
      bottomHtml += iconBtn({
        href: dashBase + '/errors?error=' + encodeURIComponent(String(errId)) + '&view=history',
        title: 'View detail & history',
        icon: 'history',
        variant: 'neutral'
      });
    }
    var html = '<div class="patcherly-row-actions__top">' + topHtml + '</div>';
    if (bottomHtml) {
      html += '<div class="patcherly-row-actions__bottom">' + bottomHtml + '</div>';
    }
    return html;
  }

  // Keyboard activation for the expandable message cell: Enter / Space
  // matches the `role="button"` + `tabindex="0"` contract on the element.
  function maybeToggleMsg(e){
    if (e.key !== 'Enter' && e.key !== ' ') return;
    var el = e.target && e.target.closest ? e.target.closest('.patcherly-msg') : null;
    if (!el) return;
    e.preventDefault();
    setMsgExpanded(el, !el.classList.contains('is-expanded'));
  }

  function bind(){
    var btn = $('patcherly-btn-refresh');
    if (btn) btn.addEventListener('click', function(e){
      e.preventDefault();
      setText($('patcherly-list-msg'),'Refreshing…');
      fetch(withAdminNonce((typeof ajaxurl!=='undefined'?ajaxurl:'') + '?action=patcherly_flush_errors_cache'), { method:'POST' })
        .finally(function(){ loadErrors(true); });
    });

    var fltLimit = $('patcherly-flt-limit');
    if (fltLimit) {
      var allowed = ['10', '25', '50', '100'];
      var initial = String((cfg && cfg.defaultLimit) ? cfg.defaultLimit : '25');
      if (allowed.indexOf(initial) === -1) initial = '25';
      fltLimit.value = initial;
      listMeta.limit = parseInt(initial, 10) || 25;
      fltLimit.addEventListener('change', function(){
        try{
          var fd = new FormData();
          fd.set('action','patcherly_save_default_limit');
          fd.set('value', this.value);
          fd.set('_ajax_nonce', cfg.adminNonce || '');
          fetch((typeof ajaxurl!=='undefined'?ajaxurl:''), { method:'POST', body: fd });
        }catch(_){ }
        resetToFirstPage();
        loadErrors(false);
      });
    }

    function bindFilterReset(el, opts) {
      if (!el) return;
      el.addEventListener('change', function () {
        if (opts && opts.syncShowIgnored) syncShowIgnoredStatusFilter();
        resetToFirstPage();
        loadErrors(false);
        updateFiltersActiveHint();
      });
    }
    bindFilterReset($('patcherly-flt-status'));
    bindFilterReset($('patcherly-flt-sev'));
    bindFilterReset($('patcherly-flt-show-ignored'), { syncShowIgnored: true });
    var fltLang = $('patcherly-flt-lang');
    if (fltLang) {
      fltLang.addEventListener('change', function () { resetToFirstPage(); loadErrors(false); updateFiltersActiveHint(); });
      fltLang.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') { e.preventDefault(); resetToFirstPage(); loadErrors(false); updateFiltersActiveHint(); }
      });
      fltLang.addEventListener('input', updateFiltersActiveHint);
    }
    var clearBtn = $('patcherly-flt-clear');
    if (clearBtn) {
      clearBtn.addEventListener('click', function (e) {
        e.preventDefault();
        clearErrorFilters();
      });
    }

    function goToPage(pageIndex) {
      listMeta.pageIndex = pageIndex;
      loadErrors(false, pageIndex);
    }
    var btnFirst = $('patcherly-page-first');
    var btnPrev = $('patcherly-page-prev');
    var btnNext = $('patcherly-page-next');
    var btnLast = $('patcherly-page-last');
    if (btnFirst) btnFirst.addEventListener('click', function (e) { e.preventDefault(); goToPage(0); });
    if (btnPrev) btnPrev.addEventListener('click', function (e) {
      e.preventDefault();
      goToPage(Math.max(0, listMeta.pageIndex - 1));
    });
    if (btnNext) btnNext.addEventListener('click', function (e) {
      e.preventDefault();
      goToPage(listMeta.pageIndex + 1);
    });
    if (btnLast) btnLast.addEventListener('click', function (e) {
      e.preventDefault();
      var pageCount = getPageCount(listMeta.total, getPageSize());
      goToPage(Math.max(0, pageCount - 1));
    });

    // Row actions - lifecycle dispatcher; buttons emit `data-act` (analyze, preview_fix,
    // approve_fix, rollback, restore, reject_patch, delete) → matching AJAX endpoint.
    var tbody = $('patcherly-errors-tbody');
    bindFiltersPanel();
    // Column manager - open/close + persistence to localStorage; menu UI ships in PHP.
    bindColumnsMenu();
    applyColumnVisibility();

    if (window.PatcherlyFormat && PatcherlyFormat.bindLegendButton) {
      PatcherlyFormat.bindLegendButton('patcherly-legend-open', { includeIgnore: true });
    }

    if (tbody) tbody.addEventListener('keydown', maybeToggleMsg);
    if (tbody) tbody.addEventListener('click', async function(e){
      var t = e.target;

      // Expandable error column - click toggles inline; double-click opens modal.
      var msgEl = t && (t.closest ? t.closest('.patcherly-msg') : null);
      if (msgEl && !t.closest('.patcherly-row-actions')) {
        if (e.detail >= 2) {
          var trMsg = msgEl.closest('tr');
          var errId = trMsg && trMsg.getAttribute('data-id');
          var item = (errId && errorsById[errId]) ? errorsById[errId] : {};
          openErrorModal(errorFullText(item), errId ? ('Error ' + errId) : 'Error details', item);
          return;
        }
        var expanded = !msgEl.classList.contains('is-expanded');
        setMsgExpanded(msgEl, expanded);
        return;
      }

      var actBtn = t && (t.closest ? t.closest('button[data-act]') : null);
      if (!actBtn) return;
      e.preventDefault();
      var act = actBtn.getAttribute('data-act');
      var tr  = actBtn.closest('tr');
      var id  = tr && tr.getAttribute('data-id');
      if (!id || !act) return;

      if (act === 'preview_fix') {
        await openPreviewModal(id);
        return;
      }
      if (act === 'rollback') {
        var reason = window.prompt('Why are you rolling back this fix? (optional)') || '';
        try {
          var jR = await doErrorAction('patcherly_error_rollback', id, { reason: reason });
          if (jR && jR.success !== false) loadErrors(true);
          else showActionFailure(actBtn, jR);
        } catch (err) { showActionFailure(actBtn, null, err); }
        return;
      }
      if (act === 'reject_patch') {
        var rejectItem = errorsById[id];
        var rejectSt = rejectItem && rejectItem.status;
        if (window.PatcherlyFormat && PatcherlyFormat.canShowRejectPatchAction && !PatcherlyFormat.canShowRejectPatchAction(rejectSt)) {
          showToast(
            'Reject patch is only available after analysis. Use Hide Error & Ignore or Delete.',
            'error'
          );
          return;
        }
        var resolution = await openRejectPatchModal();
        if (!resolution) return;
        setActBtnBusy(actBtn, true);
        actionInFlight = true;
        managePolling(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
        try {
          var jReject = await doErrorAction('patcherly_error_reject_patch', id, { resolution: resolution });
          if (jReject && jReject.success !== false) {
            if (resolution === 'not_needed') {
              showToast(dispositionText('toast_patch_not_needed', 'Patch not needed - moved to ignored.'), 'warning');
            } else if (
              resolution === 'patch_wrong' ||
              resolution === 'analysis_wrong' ||
              resolution === 'both_wrong'
            ) {
              showToast(dispositionText('toast_bad_patch', 'Bad patch - kept as analyzed. Re-analyze when ready.'), 'error');
            } else {
              showToast(dispositionText('toast_mark_fixed', 'Marked as manually fixed.'), 'warning');
            }
            await loadErrors(true);
          } else {
            showActionFailure(actBtn, jReject);
          }
        } catch (errReject) {
          showActionFailure(actBtn, null, errReject);
        } finally {
          setActBtnBusy(actBtn, false);
          actionInFlight = false;
          managePolling(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
        }
        return;
      }
      if (act === 'mark_fixed') {
        var resolutionFixed = await openMarkFixedModal();
        if (!resolutionFixed) return;
        setActBtnBusy(actBtn, true);
        actionInFlight = true;
        managePolling(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
        try {
          var jFixed = await doErrorAction('patcherly_error_mark_fixed', id, { resolution: resolutionFixed });
          if (jFixed && jFixed.success !== false) {
            showToast(dispositionText('toast_mark_fixed', 'Marked as manually fixed.'), 'warning');
            await loadErrors(true);
          } else {
            showActionFailure(actBtn, jFixed);
          }
        } catch (errFixed) {
          showActionFailure(actBtn, null, errFixed);
        } finally {
          setActBtnBusy(actBtn, false);
          actionInFlight = false;
          managePolling(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
        }
        return;
      }
      if (act === 'delete') {
        var delItem = errorsById[id];
        if (window.PatcherlyFormat && PatcherlyFormat.canDeleteError && !PatcherlyFormat.canDeleteError(delItem)) {
          showToast(
            (PatcherlyFormat.errorDeleteBlockedReason && PatcherlyFormat.errorDeleteBlockedReason(delItem))
              || 'Delete is not allowed for this error.',
            'error'
          );
          return;
        }
        setActBtnBusy(actBtn, true);
        actionInFlight = true;
        try {
          var jD = await doErrorAction('patcherly_error_delete', id);
          if (jD && jD.success !== false) { tr.remove(); showToast('Error deleted.', 'success'); }
          else showActionFailure(actBtn, jD);
        } catch (err) { showActionFailure(actBtn, null, err); }
        finally {
          setActBtnBusy(actBtn, false);
          actionInFlight = false;
        }
        return;
      }
      // Row actions → matching AJAX handlers.
      var handlerMap = {
        analyze:           'patcherly_error_analyze',
        retry_analysis:    'patcherly_error_retry_analysis',
        approve_fix:       'patcherly_error_apply_fix',
        retry_apply:       'patcherly_error_retry_apply',
        rollback:          'patcherly_error_rollback',
        restore:           'patcherly_error_restore',
        ignore:            'patcherly_error_ignore'
      };
      var handler = handlerMap[act];
      if (!handler) return;
      setActBtnBusy(actBtn, true);
      actionInFlight = true;
      managePolling(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
      try {
        // The row already shows its safety warning, so this click is the confirmation.
        var row = errorsById[id] || {};
        var confirmsWarning = act === 'approve_fix' && row.status === 'manual_review_required' && row.safety_warning;
        var jX = await doErrorAction(handler, id, confirmsWarning ? { acknowledge_safety_warning: '1' } : null);
        if (jX && jX.success !== false) {
          if (act === 'analyze' || act === 'retry_analysis') {
            var analyzeData = (jX && jX.data) || {};
            var analyzeMsg = analyzeData.user_message
              || (analyzeData.retry_scheduled ? 'Retry scheduled' : null)
              || (analyzeData.queued === false ? null : 'Analysis queued');
            if (analyzeMsg) showToast(analyzeMsg, 'ai');
          } else if (act === 'approve_fix') {
            var localApply = jX.data && jX.data.local_cache_apply ? jX.data.local_cache_apply : null;
            if (localApply && localApply.attempted && localApply.success) {
              showToast(
                localApply.cache_warmed
                  ? 'Fix fetched and applied on this site.'
                  : 'Patch applied from local cache on this site.',
                'success'
              );
              noteLocalDiskApplySuccess(id, localApply);
            } else if (localApply && localApply.attempted && !localApply.success) {
              showToast(
                localApply.message ? ('Local cache apply failed: ' + localApply.message) : 'Local cache apply failed.',
                'warning'
              );
            } else {
              var upstream = jX.data && jX.data.upstream ? jX.data.upstream : null;
              if (upstream) {
                var feedback = formatApproveDispatchFeedback(upstream);
                var toastType = feedback.level === 'warning' ? 'warning' : (feedback.level === 'info' ? 'info' : 'success');
                showToast(feedback.message, toastType, edgeRescueToastDuration(upstream));
              } else {
                showToast('Patch approved.', 'success');
              }
            }
          } else if (act === 'retry_apply') {
            var retryLocal = jX.data && jX.data.local_cache_apply ? jX.data.local_cache_apply : null;
            if (retryLocal && retryLocal.attempted && retryLocal.success) {
              showToast(
                retryLocal.cache_warmed
                  ? 'Fix fetched and applied on this site.'
                  : 'Patch applied from local cache on this site.',
                'success'
              );
              noteLocalDiskApplySuccess(id, retryLocal);
            } else if (retryLocal && retryLocal.attempted && !retryLocal.success) {
              showToast(
                retryLocal.message ? ('Local cache apply failed: ' + retryLocal.message) : 'Local cache apply failed.',
                'warning'
              );
            } else {
              var retryUpstream = jX.data && jX.data.upstream ? jX.data.upstream : null;
              if (retryUpstream && retryUpstream.apply_dispatch_ok === false) {
                var retryFmt = window.PatcherlyFormat;
                var retryShort = (retryFmt && retryFmt.formatApplyDispatchFailureMessage)
                  ? retryFmt.formatApplyDispatchFailureMessage(retryUpstream)
                  : null;
                var retryHint = (retryFmt && retryFmt.localCacheApplyFallbackHint)
                  ? retryFmt.localCacheApplyFallbackHint(retryUpstream)
                  : null;
                var retryErr = String(retryUpstream.apply_dispatch_error || '').trim();
                showToast(
                  retryShort || (retryErr ? ('Retry Patch failed to dispatch: ' + retryErr) : 'Retry Patch failed to dispatch.'),
                  retryHint ? 'info' : 'warning',
                  retryHint ? edgeRescueToastDuration(retryUpstream) : undefined
                );
              } else {
                var retryUpstreamOk = jX.data && jX.data.upstream ? jX.data.upstream : null;
                var retryFmtOk = window.PatcherlyFormat;
                if (retryFmtOk && retryFmtOk.formatRetryDispatchFeedback && retryUpstreamOk) {
                  var retryFb = retryFmtOk.formatRetryDispatchFeedback(retryUpstreamOk);
                  var retryToast =
                    retryFb.level === 'warning' ? 'warning' : (retryFb.level === 'info' ? 'info' : 'success');
                  showToast(retryFb.message, retryToast);
                } else {
                  showToast('Apply re-dispatched - waiting for the connector.', 'success');
                }
              }
            }
          }
          await loadErrors(true);
        } else {
          if (act === 'ignore') {
            var ignoreMsg = (jX && jX.data && jX.data.message) || 'Hide Error & Ignore failed.';
            showToast(ignoreMsg, 'warning');
          } else {
            showActionFailure(actBtn, jX);
          }
        }
      } catch (err) {
        showActionFailure(actBtn, null, err);
      } finally {
        setActBtnBusy(actBtn, false);
        actionInFlight = false;
        managePolling(Object.keys(errorsById).map(function (k) { return errorsById[k]; }));
      }
      return;
    });

    // Bulk select + delete
    var selAll = document.getElementById('patcherly-cb-all');
    if (selAll && tbody){
      selAll.addEventListener('change', function(){
        tbody.querySelectorAll('.patcherly-row-cb').forEach(function(cb){ cb.checked = selAll.checked; });
      });
    }
    var bulkBtn = document.getElementById('patcherly-btn-del-selected');
    if (bulkBtn && tbody){
      bulkBtn.addEventListener('click', async function(e){
        e.preventDefault();
        var ids = Array.from(tbody.querySelectorAll('tr'))
          .filter(function(row){ var cb = row.querySelector('.patcherly-row-cb'); return cb && cb.checked; })
          .map(function(row){ return row.getAttribute('data-id'); })
          .filter(Boolean);
        if (!ids.length) return;
        var deletable = ids.filter(function(id) {
          var item = errorsById[id];
          if (window.PatcherlyFormat && PatcherlyFormat.canDeleteError) {
            return PatcherlyFormat.canDeleteError(item);
          }
          return true;
        });
        if (!deletable.length) {
          showToast('Selected errors cannot be deleted after apply. Use Hide Error & Ignore instead.', 'error');
          return;
        }
        if (deletable.length < ids.length) {
          var skipped = ids.length - deletable.length;
          if (!window.confirm(
            'Delete ' + deletable.length + ' of ' + ids.length + ' selected error(s)? '
            + skipped + ' cannot be deleted after apply - use Hide Error & Ignore for those.'
          )) {
            return;
          }
        }
        try{
          var fd = new FormData();
          fd.set('action', 'patcherly_error_bulk_delete');
          fd.set('ids', JSON.stringify(deletable));
          fd.set('_ajax_nonce', cfg.adminNonce || '');
          var r = await fetch(ajaxurl, { method: 'POST', body: fd });
          var j = await parseAjaxResponse(r);
          if (j && j.success !== false) {
            Array.from(tbody.querySelectorAll('tr')).forEach(function(row){
              if (deletable.indexOf(row.getAttribute('data-id')) !== -1) row.remove();
            });
            try { await fetch(withAdminNonce((typeof ajaxurl!=='undefined'?ajaxurl:'') + '?action=patcherly_flush_errors_cache'), { method:'POST' }); }catch(_){ }
            loadErrors(true);
            showToast(deletable.length === 1 ? '1 error deleted.' : (deletable.length + ' errors deleted.'), 'success');
          } else {
            var bmsg = (j && j.data && (j.data.message || j.data.error)) || 'Delete failed.';
            showToast(bmsg, 'error');
          }
        }catch(err){
          var bulkMsg = (err && err.message) ? err.message : 'Delete failed.';
          showToast('Delete failed: ' + bulkMsg, 'error');
        }
      });
    }
  }

  if (document.readyState === 'complete') { bind(); loadErrors(false); }
  else { window.addEventListener('load', function(){ bind(); loadErrors(false); }); }
})();
