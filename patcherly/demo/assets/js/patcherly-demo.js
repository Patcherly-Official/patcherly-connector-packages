/**
 * Patcherly Demo Mode - front-end controller.
 *
 * Strict contract (locked by tests/test-demo-self-contained.php):
 *   - NO `wp_remote_*` (PHP side) - this file is JS-only anyway.
 *   - NO `fetch(ajaxurl)` / `admin-ajax.php` calls.
 *   - NO `localStorage` (sessionStorage only - per-tab).
 *   - The ONLY network call is `fetch(cfg.dataUrl)` against the bundled
 *     `demo/demo_data.json` URL, which is a local plugin asset.
 *
 * Rows, status tabs, the error panel, dialogs and toasts come from
 * assets/js/patcherly-errors-ui.js, the same module the real Errors page uses, so the
 * demo cannot drift from it. Actions here only move mocked rows through
 * `demo_data.json` transitions.
 *
 * If you change this file, re-run `php tests/test-demo-self-contained.php`
 * before committing.
 */
(function () {
  var __ = wp.i18n.__, sprintf = wp.i18n.sprintf;
  var i18n = window.PATCHERLY_DEMO_I18N || {};
  function t(key, fallback) {
    if (i18n && Object.prototype.hasOwnProperty.call(i18n, key) && i18n[key] != null && i18n[key] !== '') {
      return i18n[key];
    }
    return fallback != null ? fallback : key;
  }
  var UI = window.PatcherlyErrorsUi;
  var F = window.PatcherlyFormat || {};
  var wrap = document.querySelector('[data-patcherly-demo]');
  if (!wrap || !UI) { return; }
  var dataUrl = wrap.getAttribute('data-demo-data-url') || '';
  var P = 'patcherly-demo';
  var STATE_KEY = 'patcherly_demo_state_v2';
  var TOUR_SEEN_KEY = 'patcherly_demo_tour_seen_v1';
  // sessionStorage only - localStorage forbidden by tests/test-demo-self-contained.php.
  var cols = UI.columns({ storage: window.sessionStorage, key: 'patcherly_demo_columns_v3', prefix: P });

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]);
    });
  }
  function fmtDate(value) {
    if (value == null || value === '') return ' - ';
    var dt = window.PATCHERLY_DEMO_DT || {};
    if (F.formatDateTimeIso) {
      return F.formatDateTimeIso(value, {
        timezone: dt.timezone,
        locale: dt.locale,
        hour12: dt.hour12,
        date_format: dt.date_format,
        time_format: dt.time_format
      });
    }
    return String(value);
  }
  function toast(message) { UI.toast(message, 'info'); }

  // ── Mock state machine ──
  var transitions = {};
  var baseData = [];
  var current = [];
  var group = 'needs';
  var page = { index: 0, limit: 25 };
  var panel = null;
  var selection = null;

  function loadState() {
    try {
      var p = JSON.parse(window.sessionStorage.getItem(STATE_KEY) || 'null');
      if (p && Array.isArray(p.errors)) return p.errors;
    } catch (_) { /* fresh state */ }
    return null;
  }
  function saveState() {
    try { window.sessionStorage.setItem(STATE_KEY, JSON.stringify({ errors: current, ts: Date.now() })); } catch (_) { /* private mode */ }
  }
  function clearState() {
    try { window.sessionStorage.removeItem(STATE_KEY); } catch (_) { /* private mode */ }
  }
  function find(id) {
    for (var i = 0; i < current.length; i++) if (current[i].id === id) return current[i];
    return null;
  }
  function nextStatus(status, action) {
    return (transitions[status] || {})[action] || null;
  }

  // ── Filters, tabs, pager (client-side) ──
  function filterValues() {
    return {
      status: ($(P + '-flt-status') || {}).value || '',
      severity: ($(P + '-flt-sev') || {}).value || '',
      language: (($(P + '-flt-lang') || {}).value || '').trim().toLowerCase()
    };
  }
  function passesFilters(e, f) {
    if (f.severity && e.severity !== f.severity) return false;
    if (f.language && String(e.language || '').toLowerCase().indexOf(f.language) === -1) return false;
    return true;
  }
  function render() {
    var tbody = $(P + '-tbody');
    if (!tbody) return;
    var f = filterValues();
    var rows = current.filter(function (e) { return passesFilters(e, f); });
    var counts = {};
    UI.STATUS_GROUPS.forEach(function (g) {
      counts[g] = rows.filter(function (e) { return g === 'all' || UI.statusGroup(e.status) === g; }).length;
    });
    var active = f.status ? UI.statusGroup(f.status) : group;
    rows = rows.filter(function (e) {
      if (f.status) return e.status === f.status;
      return group === 'all' || UI.statusGroup(e.status) === group;
    });
    var start = page.index * page.limit;
    if (start >= rows.length && page.index > 0) {
      page.index = Math.max(0, Math.ceil(rows.length / page.limit) - 1);
      start = page.index * page.limit;
    }
    var visible = rows.slice(start, start + page.limit);
    var opts = { ctx: { quotaExhausted: false }, fmtDate: fmtDate, isVisible: cols.isVisible };
    tbody.innerHTML = visible.length
      ? visible.map(function (e) { return UI.rowHtml(e, opts); }).join('')
      : UI.emptyRowHtml(t('noResults', 'No errors match these filters.'));
    cols.apply();
    UI.renderTabs(P, active, counts);
    UI.renderPager(P, { total: rows.length, offset: start, limit: page.limit });
    var clear = $(P + '-flt-clear');
    if (clear) clear.hidden = !(f.status || f.severity || f.language);
    if (selection) selection.sync();
    var openId = panel && panel.currentId();
    if (openId && find(openId)) panel.refresh(find(openId));
  }

  // ── Actions ──
  var TOASTS = {
    analyze:      ['toast_analyzing',   __('AI analysis started (mock).', 'patcherly')],
    approve_fix:  ['toast_applying',    __('Applying the AI-drafted fix (mock).', 'patcherly')],
    retry_apply:  ['toast_applying',    __('Applying the AI-drafted fix (mock).', 'patcherly')],
    reject_patch_manual_suggestion: ['toast_reject_patch', __('Patch rejected (mock).', 'patcherly')],
    reject_patch_manual_own:        ['toast_reject_patch', __('Patch rejected (mock).', 'patcherly')],
    reject_patch_not_needed:        ['toast_reject_patch', __('Patch rejected (mock).', 'patcherly')],
    reject_patch_patch_wrong:       ['toast_bad_patch', __('Marked as bad patch (mock).', 'patcherly')],
    reject_patch_analysis_wrong:    ['toast_bad_patch', __('Marked as bad patch (mock).', 'patcherly')],
    reject_patch_both_wrong:        ['toast_bad_patch', __('Marked as bad patch (mock).', 'patcherly')],
    mark_fixed_manual_suggestion:   ['toast_mark_fixed', __('Marked as manually patched (mock).', 'patcherly')],
    mark_fixed_manual_own:          ['toast_mark_fixed', __('Marked as manually patched (mock).', 'patcherly')],
    rollback:     ['toast_rolling_back', __('Restoring the backup (mock).', 'patcherly')],
    restore:      ['toast_restored',    __('Error restored to pending (mock).', 'patcherly')],
    ignore:       ['toast_ignored',     __('Hidden from the main list (mock).', 'patcherly')]
  };
  /** Disposition fields the real API stores, so the demo shows the same badges. */
  function stampDisposition(e, action) {
    var m = action.match(/^(reject_patch|mark_fixed)_(.+)$/);
    if (!m) return;
    e.resolution = m[2];
    e.resolution_path = m[1];
    if (m[2] === 'not_needed') e.ignore_reason = 'reject_patch_not_needed';
    else delete e.ignore_reason;
  }
  function performAction(id, action) {
    var e = find(id);
    if (!e) return;
    if (action === 'delete') {
      current = current.filter(function (x) { return x.id !== id; });
      if (panel.currentId() === id) panel.close();
      saveState();
      render();
      toast(t('toast_deleted', 'Deleted (mock).'));
      return;
    }
    var nxt = nextStatus(e.status, action);
    if (!nxt) return;
    e.status = nxt;
    stampDisposition(e, action);
    saveState();
    render();
    var tc = TOASTS[action];
    if (tc) toast(t(tc[0], tc[1]));
    // Long-running steps finish on their own a moment later, like the live lifecycle.
    if (e.status === 'pending_analysis' || e.status === 'applying' || e.status === 'rolling_back') {
      setTimeout(function () {
        var still = find(id);
        var after = still && nextStatus(still.status, 'tick');
        if (!after) return;
        still.status = after;
        saveState();
        render();
        if (after === 'fixed') toast(t('toast_fix_applied', 'AI-drafted fix applied (mock).'));
        else if (after === 'rolled_back') toast(t('toast_rolled_back', 'Restored from backup (mock).'));
        else if (after === 'analyzed') toast(t('toast_analyzed', 'Analysis finished (mock).'));
      }, 1800);
    }
  }
  function handleAction(act, id) {
    var e = find(id);
    if (!e) return;
    if (act === 'open') { panel.open(e, 'overview'); return; }
    if (act === 'preview_fix') { panel.open(e, 'analysis'); return; }
    if (act === 'open_prior') return;
    if (act === 'reject_patch') {
      UI.chooseRejectResolution().then(function (r) { if (r) performAction(id, 'reject_patch_' + r.choice); });
      return;
    }
    if (act === 'mark_fixed') {
      UI.chooseMarkFixedResolution().then(function (r) { if (r) performAction(id, 'mark_fixed_' + r.choice); });
      return;
    }
    performAction(id, act === 'retry_analysis' ? 'analyze' : act);
  }
  /** Illustrative analysis for the panel's Analysis & Patch tab (no AI call). */
  function mockAnalysis(e) {
    if (F.errorMayHaveAnalysisRecord && !F.errorMayHaveAnalysisRecord(e.status)) return null;
    var file = e.file || 'unknown.php';
    return {
      explanation: t('preview_ai_comment_body', 'In the real product, the AI explains the root cause and how the patch resolves it here.'),
      confidence: 92,
      patch: {
        patch: ['--- a/' + file, '+++ b/' + file, '@@ ~line ' + (e.line || 0) + ' @@',
          __('- (illustrative - in the real product this is the live AI-drafted patch)', 'patcherly'),
          __('+ // The actual bug fix diff will appear here, in a real analyzed error patch.', 'patcherly')].join('\n'),
        files_affected: [file],
        lines_changed: 2
      }
    };
  }
  function bulkDelete(ids) {
    if (!ids.length) return;
    current = current.filter(function (e) { return ids.indexOf(e.id) === -1; });
    if (ids.indexOf(panel.currentId()) !== -1) panel.close();
    saveState();
    render();
    toast(t('toast_deleted', 'Deleted (mock).'));
  }

  // ── Guided tour ──
  // Steps with `selector: null` render as centered cards (intro and outro). The numbered
  // steps walk through the same Errors page the operator gets after connecting.
  var TOUR = [
    {
      selector: null,
      title: __('Welcome to Patcherly', 'patcherly'),
      body: __('Patcherly watches your WordPress site for errors and bugs. When it spots one, our AI drafts a fix and shows you a clear before/after. You approve, and Patcherly patches your code safely - with a backup and one-click rollback. This is a safe demo: no real changes, no AI calls, no data leaves your server.', 'patcherly')
    },
    { selector: '[data-tour="tabs"]', title: __('Status tabs', 'patcherly'), body: __('Needs action lists the errors waiting for you. Resolved, Ignored & excluded and All hold the rest.', 'patcherly') },
    { selector: '[data-tour="status"]', title: __('Status', 'patcherly'), body: __('Each error moves through: Pending → Pending analysis → Ready to Patch → Applying → Patched. Point at any status badge for details.', 'patcherly') },
    { selector: '[data-tour="actions"]', title: __('One next step per row', 'patcherly'), body: __('Each row shows the button for its next step, like Analyze with AI or Preview patch. Point at a row for Ignore and Delete. Tick rows to delete several at once.', 'patcherly') },
    { selector: '.patcherly-err-open', title: __('Open an error', 'patcherly'), body: __('Click a row to open its panel: what happened, what the AI found and the patch, with Apply patch and Reject patch at the bottom.', 'patcherly') },
    { selector: '[data-tour="filters"]', title: __('Filters', 'patcherly'), body: __('Narrow the list by status, severity or language - the same filters as your Patcherly dashboard.', 'patcherly') },
    { selector: null, title: __('Demo only - not your live errors', 'patcherly'), outro: true }
  ];
  var tourIdx = -1;

  function dashboardTourLinks() {
    var cfg = window.PATCHERLY_DEMO || {};
    var base = String(cfg.dashboardUrl || 'https://app.patcherly.com').replace(/\/$/, '');
    return {
      home: base + '/',
      pair: String(cfg.homeUrl || cfg.settingsUrl || ''),
      wpErrors: String(cfg.errorsUrl || ''),
      settings: String(cfg.settingsUrl || '')
    };
  }
  function tourExternalLink(href, label) {
    if (!href) return esc(label);
    return '<a class="patcherly-demo-tour__link" href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + esc(label) + '</a>';
  }
  function buildOutroTourBodyHtml() {
    var links = dashboardTourLinks();
    return esc(t('tour_outro_body', 'Mock data only. After you connect from %1$s, live errors appear in %2$s. Hide Demo from %4$s when finished.'))
      .replace('%1$s', tourExternalLink(links.pair, t('tour_link_home', 'Home')))
      .replace('%2$s', tourExternalLink(links.wpErrors, t('tour_link_wp_errors', 'Patcherly → Errors')))
      .replace('%3$s', tourExternalLink(links.home, t('tour_link_dashboard', 'dashboard')))
      .replace('%4$s', tourExternalLink(links.settings, t('tour_link_settings', 'Settings')));
  }
  function renderTourBodyAndCta(bubble, step) {
    var bodyEl = bubble.querySelector('.patcherly-demo-tour__body');
    var ctaEl = bubble.querySelector('.patcherly-demo-tour__cta');
    if (step.outro) {
      bodyEl.innerHTML = buildOutroTourBodyHtml();
      ctaEl.hidden = false;
      ctaEl.innerHTML = '<a class="patcherly-btn patcherly-btn--sm patcherly-btn--primary patcherly-demo-tour__cta-btn" href="' + esc(dashboardTourLinks().home)
        + '" target="_blank" rel="noopener noreferrer">' + esc(t('tour_outro_go_dashboard', 'Go to dashboard')) + '</a>';
    } else {
      bodyEl.textContent = step.body || '';
      ctaEl.hidden = true;
      ctaEl.innerHTML = '';
    }
  }
  function positionTourBubble(target, bubble) {
    var margin = 20;
    var gap = 12;
    try { target.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (_) { /* old browsers */ }
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        var rect = target.getBoundingClientRect();
        var bw = bubble.offsetWidth || 340;
        var bh = bubble.offsetHeight || 200;
        var top = rect.bottom + gap;
        if (top + bh + margin > window.innerHeight) {
          var above = rect.top - bh - gap;
          top = above >= margin ? above : Math.max(margin, window.innerHeight - bh - margin);
        }
        var left = Math.min(Math.max(margin, rect.left), window.innerWidth - bw - margin);
        bubble.style.top = top + 'px';
        bubble.style.left = left + 'px';
      });
    });
  }
  function numberedSteps() {
    return TOUR.filter(function (s) { return s.selector; }).length;
  }
  function showTourStep() {
    var overlay = $('patcherly-demo-tour-overlay');
    var bubble = overlay && overlay.querySelector('.patcherly-demo-tour__bubble');
    if (!overlay || !bubble) return;
    if (tourIdx < 0 || tourIdx >= TOUR.length) { closeTour(true); return; }
    var step = TOUR[tourIdx];
    document.querySelectorAll('.patcherly-demo-tour-highlight').forEach(function (n) {
      n.classList.remove('patcherly-demo-tour-highlight');
    });
    var target = step.selector ? document.querySelector(step.selector) : null;
    if (step.selector && !target) { tourIdx++; showTourStep(); return; }
    overlay.hidden = false;
    overlay.querySelector('.patcherly-demo-tour__title').textContent = step.title;
    var stepEl = overlay.querySelector('.patcherly-demo-tour__step');
    if (stepEl) {
      var n = TOUR.slice(0, tourIdx + 1).filter(function (s) { return s.selector; }).length;
      stepEl.textContent = step.selector ? t('tour_step', 'Step %1$s of %2$s').replace('%1$s', n).replace('%2$s', numberedSteps()) : '';
      stepEl.hidden = !step.selector;
    }
    var back = overlay.querySelector('[data-tour-act="back"]');
    if (back) back.hidden = tourIdx === 0;
    renderTourBodyAndCta(bubble, step);
    bubble.classList.toggle('is-centered', !target);
    if (!target) {
      bubble.style.top = '';
      bubble.style.left = '';
      return;
    }
    target.classList.add('patcherly-demo-tour-highlight');
    positionTourBubble(target, bubble);
  }
  function startTour(force) {
    try {
      if (!force && window.sessionStorage.getItem(TOUR_SEEN_KEY)) return;
    } catch (_) { /* private mode: show it */ }
    tourIdx = 0;
    showTourStep();
  }
  function closeTour(remember) {
    var overlay = $('patcherly-demo-tour-overlay');
    if (overlay) overlay.hidden = true;
    document.querySelectorAll('.patcherly-demo-tour-highlight').forEach(function (n) {
      n.classList.remove('patcherly-demo-tour-highlight');
    });
    if (remember) {
      try { window.sessionStorage.setItem(TOUR_SEEN_KEY, '1'); } catch (_) { /* private mode */ }
      toast(t('tour_done', 'Tour finished - explore as you like.'));
    }
  }

  // ── Wiring ──
  function bind() {
    var tbody = $(P + '-tbody');
    panel = UI.createPanel({
      fmtDate: fmtDate,
      ctx: function () { return { quotaExhausted: false }; },
      loadAnalysis: mockAnalysis,
      onAction: handleAction
    });
    tbody.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('[data-act]') : null;
      var tr = btn && btn.closest('tr[data-id]');
      if (!btn || !tr || btn.disabled) return;
      e.preventDefault();
      handleAction(btn.getAttribute('data-act'), tr.getAttribute('data-id'));
    });
    selection = UI.bindSelection(P, tbody, bulkDelete);

    function refilter() { page.index = 0; render(); }
    [P + '-flt-status', P + '-flt-sev', P + '-flt-lang'].forEach(function (id) {
      var el = $(id);
      if (!el) return;
      el.addEventListener('change', refilter);
      if (el.tagName === 'INPUT') el.addEventListener('input', refilter);
    });
    $(P + '-flt-clear').addEventListener('click', function (e) {
      e.preventDefault();
      [P + '-flt-status', P + '-flt-sev', P + '-flt-lang'].forEach(function (id) { $(id).value = ''; });
      refilter();
    });
    $(P + '-tabs').addEventListener('click', function (e) {
      var b = e.target && e.target.closest ? e.target.closest('[data-group]') : null;
      if (!b) return;
      group = b.getAttribute('data-group');
      $(P + '-flt-status').value = '';
      refilter();
    });
    var limitEl = $(P + '-flt-limit');
    limitEl.value = '25';
    limitEl.addEventListener('change', function () { page.limit = parseInt(limitEl.value, 10) || 25; refilter(); });
    var nav = {
      first: function () { return 0; },
      prev: function () { return page.index - 1; },
      next: function () { return page.index + 1; },
      last: function () { return Number.MAX_SAFE_INTEGER; }
    };
    Object.keys(nav).forEach(function (name) {
      $(P + '-page-' + name).addEventListener('click', function (e) {
        e.preventDefault();
        page.index = Math.max(0, nav[name]());
        render();
      });
    });
    cols.bindMenu(render);
    if (F.bindLegendButton) F.bindLegendButton(P + '-legend-open');

    $('patcherly-demo-reset').addEventListener('click', function () {
      clearState();
      current = JSON.parse(JSON.stringify(baseData));
      panel.close();
      render();
      toast(t('reset', 'Demo state reset.'));
    });
    $('patcherly-demo-tour').addEventListener('click', function () { startTour(true); });
    var overlay = $('patcherly-demo-tour-overlay');
    overlay.addEventListener('click', function (e) {
      var act = e.target && e.target.closest ? e.target.closest('[data-tour-act]') : null;
      if (act) {
        var name = act.getAttribute('data-tour-act');
        if (name === 'next') { tourIdx++; showTourStep(); }
        else if (name === 'back') { tourIdx = Math.max(0, tourIdx - 1); showTourStep(); }
        else closeTour(true);
        return;
      }
      var bubble = overlay.querySelector('.patcherly-demo-tour__bubble');
      if (!bubble.contains(e.target)) closeTour(true);
    });
  }

  function readInlineJson() {
    var scriptEl = document.getElementById('patcherly-demo-data-inline');
    var raw = (scriptEl && scriptEl.textContent) || wrap.getAttribute('data-demo-data-json') || '';
    if (!raw) return null;
    try { return JSON.parse(raw); } catch (e) {
      console.error('Patcherly demo inline JSON parse failed', e);
      return null;
    }
  }
  function failDemoLoad(err) {
    var tbody = $(P + '-tbody');
    var msg = __('Demo data failed to load.', 'patcherly');
    if (err && err.message) {
      console.error('Patcherly demo:', err.message);
      if (err.message.indexOf('HTTP') === 0) /* translators: %s: error code */
        msg = sprintf(__('Demo data unavailable (%s)', 'patcherly'), err.message);
    }
    if (tbody) tbody.innerHTML = UI.emptyRowHtml(msg, true);
  }
  function bootstrap() {
    var stored = loadState();
    function applyJson(json) {
      baseData = Array.isArray(json.errors) ? json.errors : [];
      transitions = json.transitions || {};
      current = stored && stored.length ? stored : JSON.parse(JSON.stringify(baseData));
      bind();
      render();
      setTimeout(function () { startTour(false); }, 600);
    }
    var inline = readInlineJson();
    if (inline) {
      try { applyJson(inline); } catch (e) { failDemoLoad(e); }
      return;
    }
    if (!dataUrl) {
      failDemoLoad(new Error('Demo data URL missing'));
      return;
    }
    fetch(dataUrl, { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(applyJson)
      .catch(failDemoLoad);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap);
  } else {
    bootstrap();
  }
})();
