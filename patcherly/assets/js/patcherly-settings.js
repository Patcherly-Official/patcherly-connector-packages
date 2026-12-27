(function(){
  var __ = wp.i18n.__, sprintf = wp.i18n.sprintf;
  var cfg = window.PATCHERLY_SETTINGS || {
    url: '', dashboardUrl: '', oauthConnected: false, oauthExpiresAt: '', oauthScope: '',
    ajaxNonce: '', adminNonce: '', clientId: '', siteHost: '',
    stepLabels: {}, stepCopy: {}
  };
  function $(id){ return document.getElementById(id); }

  // Shared response helpers remain here for Settings diagnostics.
  function copy(key, fallback) {
    return (cfg.stepCopy && cfg.stepCopy[key]) || fallback;
  }

  function withAdminNonce(url){
    if (!cfg.adminNonce) return url;
    return url + (url.indexOf('?') === -1 ? '?' : '&') + '_ajax_nonce=' + encodeURIComponent(cfg.adminNonce);
  }

  function initStatus(){
    if (!window.PatcherlyStatus) return;
    if (document.getElementById('patcherly-status-panel')) window.PatcherlyStatus.init('patcherly', cfg.url);
    if (document.getElementById('patcherly-paths-status-panel')) window.PatcherlyStatus.init('patcherly-paths', cfg.url);
  }

  function refreshAllStatus(){
    if (!window.PatcherlyStatus) return;
    if (document.getElementById('patcherly-status-panel')) window.PatcherlyStatus.refresh('patcherly');
    if (document.getElementById('patcherly-paths-status-panel')) window.PatcherlyStatus.refresh('patcherly-paths');
  }

  var FRIENDLY_OAUTH_ERROR = {
    invalid_client: __('Patcherly doesn\'t recognize this site yet. Make sure it\'s added as a Site on your Patcherly dashboard, then try again.', 'patcherly'),
    invalid_request: __('Patcherly couldn\'t accept the connection request. Refresh the page and try again.', 'patcherly'),
    invalid_scope: __('The Patcherly API needs an update before this plugin version can connect. Try again in a few minutes - if it keeps failing, contact support.', 'patcherly'),
    unauthorized_client: __('This site isn\'t authorized to connect to Patcherly. Contact support if this looks wrong.', 'patcherly'),
    unsupported_grant_type: __('Patcherly couldn\'t process this connection method. Update the plugin and try again.', 'patcherly'),
    access_denied: __('Connection was declined at the Patcherly dashboard. Click Connect with Patcherly again to retry.', 'patcherly'),
    expired_token: __('The connection code expired before it was approved. Click Connect with Patcherly again to get a new code.', 'patcherly'),
    authorization_pending: __('Waiting for you to approve this site at the Patcherly dashboard…', 'patcherly'),
    slow_down: __('Slowing the connection check - your site will keep trying automatically.', 'patcherly'),
    target_not_registered: __('This site isn\'t on Patcherly yet. Sign up (or sign in), add it as a Site, then click Connect with Patcherly again.', 'patcherly')
  };
  function prettifyErrorCode(code) {
    if (!code || typeof code !== 'string') return '';
    return code.replace(/[_-]+/g, ' ').replace(/\s+/g, ' ').trim().replace(/^./, function(c){ return c.toUpperCase(); });
  }
  function isApiDownFailure(status, payload) {
    if (status >= 500) return true;
    if (payload && typeof payload.http_code === 'number' && payload.http_code >= 500) return true;
    if (payload && typeof payload.error === 'string') {
      var lc = payload.error.toLowerCase();
      return lc.indexOf('upstream http 5') === 0 || lc.indexOf('connection failed') === 0 || lc.indexOf('request failed') === 0 || lc.indexOf('server error ') === 0;
    }
    return false;
  }
  function isFetchTransportError(err) {
    if (!err) return false;
    if (err.name === 'TypeError') return true;
    var msg = (err.message || '').toLowerCase();
    return msg.indexOf('failed to fetch') !== -1 || msg.indexOf('networkerror') !== -1 || msg.indexOf('load failed') !== -1 || msg.indexOf('network request failed') !== -1;
  }
  async function parseFailure(r) {
    var ctype = (r.headers.get('Content-Type') || '').toLowerCase();
    var payload = null;
    var message = '';
    if (ctype.indexOf('application/json') !== -1) {
      try {
        var j = await r.json();
        var data = (j && typeof j === 'object' && 'data' in j) ? j.data : j;
        payload = (data && typeof data === 'object') ? data : null;
        if (payload && typeof payload.message === 'string' && payload.message) message = payload.message;
        else if (payload && typeof payload.error === 'string' && payload.error) message = FRIENDLY_OAUTH_ERROR[payload.error] || prettifyErrorCode(payload.error);
      } catch (_) {}
    }
    var apiDown = isApiDownFailure(r.status, payload);
    if (apiDown) message = copy('err_api_down', 'We couldn\'t reach the Patcherly API. The service may be temporarily down - please try again in a few minutes.');
    else if (!message) {
      if (r.status === 0) {
        message = copy('err_network', 'Couldn\'t reach Patcherly. Check your internet connection and try again in a few minutes. If the issue persists contact %s.').replace('%s', copy('err_network_support', 'Patcherly Support'));
        apiDown = true;
      } else message = 'HTTP ' + r.status;
    }
    return { message: message, payload: payload, isApiDown: apiDown };
  }
  function apiDownError(parsed) {
    var error = new Error(parsed.message);
    error.isApiDown = !!parsed.isApiDown;
    return error;
  }
  // Diagnostics - each row owns a result panel keyed by `data-diag-result="<id>"`.
  // showDiagResult() writes a status line ('info'/'ok'/'fail') or a <pre> code block.
  function diagResultEl(id){
    return document.querySelector('[data-diag-result="' + id + '"]');
  }

  function showDiagResult(id, kind, text, opts){
    var el = diagResultEl(id);
    if (!el) return;
    el.removeAttribute('hidden');
    el.classList.remove('is-info', 'is-ok', 'is-fail');
    el.classList.add('is-' + (kind || 'info'));
    if (opts && opts.code) {
      // Code mode: build a <pre> with the textual payload so JSON dumps
      // retain whitespace + horizontal scrolling. textContent (not
      // innerHTML) keeps the payload safe even if a future server-side
      // hook puts raw HTML in there.
      el.innerHTML = '';
      var pre = document.createElement('pre');
      pre.className = 'patcherly-diagnostic-result__code';
      pre.textContent = text || '';
      el.appendChild(pre);
      return;
    }
    el.innerHTML = '';
    var body = document.createElement('div');
    body.className = 'patcherly-diagnostic-result__body';
    var line = document.createElement('span');
    line.className = 'patcherly-diagnostic-result__line';
    line.textContent = text || '';
    body.appendChild(line);
    if (opts && opts.contact) {
      var a = document.createElement('a');
      a.className = 'patcherly-diagnostic-result__contact';
      a.href = 'https://patcherly.com/contact';
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = copy('err_contact_cta', 'Contact Patcherly if the problem persists →');
      body.appendChild(a);
    }
    // dashboardUrl is rendered as an emerald CTA-style link - used when a
    // diagnostic needs a deep-link back to the dashboard (e.g. Test Mode toggle).
    if (opts && opts.dashboardUrl) {
      var d = document.createElement('a');
      d.className = 'patcherly-diagnostic-result__contact';
      d.href = String(opts.dashboardUrl);
      d.target = '_blank';
      d.rel = 'noopener noreferrer';
      d.textContent = (opts && opts.dashboardLabel) || __('Open Patcherly dashboard →', 'patcherly');
      body.appendChild(d);
    }
    el.appendChild(body);
  }

  async function testConnection(e){
    if(e) e.preventDefault();
    if(!cfg.url){ showDiagResult('test', 'fail', __('Missing Patcherly URL', 'patcherly')); return false; }
    showDiagResult('test', 'info', __('Testing…', 'patcherly'));
    try {
      var r = await fetch(withAdminNonce(ajaxurl + '?action=patcherly_test_connection'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      if(!r.ok) {
        var parsed = await parseFailure(r);
        throw apiDownError(parsed);
      }
      var j = await r.json();
      // When the site isn't paired yet the PHP handler falls back to the public
      // /health/summary probe, which only proves the API URL is reachable - not
      // that credentials are accepted. Render that as an info banner so the
      // operator isn't misled into thinking pairing succeeded.
      if (j && j.paired === false) {
        showDiagResult('test', 'info', copy('test_reachable_unpaired',
          'Patcherly API is reachable, but this site isn\'t connected yet. Connect from Home before testing the signed connection.'));
        if (window.PatcherlyStatus) refreshAllStatus();
        return false;
      }
      // Terse summary - full detail lives in the Connector Status table above.
      var bits = [];
      if (j.target_status) bits.push('target=' + j.target_status);
      if (j.oauth_status)  bits.push('oauth=' + j.oauth_status);
      showDiagResult('test', 'ok', 'OK' + (bits.length ? ' (' + bits.join(', ') + ')' : ''));
      if (window.PatcherlyStatus) refreshAllStatus();
    } catch(err){
      var down = (err && err.isApiDown) || isFetchTransportError(err);
      var msg = down
        ? copy('err_api_down', 'We couldn\'t reach the Patcherly API. The service may be temporarily down - please try again in a few minutes.')
        : ((err && err.message) || __('Unknown error', 'patcherly'));
      showDiagResult('test', 'fail', msg, { contact: down });
    }
    return false;
  }

  // Advanced-settings deep-link - pops the <details> open, scrolls a row into view, briefly
  // highlights it. row-key currently supports "context-consent".
  function openAdvancedSetting(rowKey){
    var details = $('patcherly-advanced-details');
    if (!details) {
      var cfgLocal = window.PATCHERLY_SETTINGS || {};
      var settingsUrl = cfgLocal.settingsUrl || '';
      if (settingsUrl) {
        var hash = rowKey === 'rescue-mu' ? '#patcherly-advanced-rescue-mu' : '#patcherly-advanced-context-consent';
        window.location.href = settingsUrl + hash;
      }
      return;
    }
    if (details.tagName === 'DETAILS') {
      details.open = true;
    }
    var target = null;
    if (rowKey === 'context-consent') {
      var anchor = $('patcherly-advanced-context-consent');
      if (anchor) {
        target = anchor.closest('tr') || anchor;
      } else {
        var firstRadio = details.querySelector('input[type="radio"][name="patcherly_context_consent"]');
        if (firstRadio) {
          target = firstRadio.closest('tr') || firstRadio;
        }
      }
    } else if (rowKey === 'rescue-mu') {
      var rescueAnchor = $('patcherly-advanced-rescue-mu');
      if (rescueAnchor) {
        target = rescueAnchor.closest('tr') || rescueAnchor;
      }
    }
    var scrollTarget = target || details;
    try { scrollTarget.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (_) {}
    if (target && target.classList) {
      target.classList.add('patcherly-advanced-highlight');
      window.setTimeout(function(){ target.classList.remove('patcherly-advanced-highlight'); }, 1800);
    }
  }

  var siteContextLoadToken = 0;

  var CONSENT_LABELS = {
    full: __('Full', 'patcherly'),
    minimal: __('Minimal', 'patcherly'),
    off: __('Off', 'patcherly'),
    pending: __('Not set', 'patcherly')
  };

  function formatContextSnapshot(data) {
    var lines = [];
    lines.push(/* translators: %s: site context sharing level */
      sprintf(__('Consent tier: %s', 'patcherly'), CONSENT_LABELS[data.consent] || __('Unknown', 'patcherly')));
    if (data.last_upload_at) {
      lines.push(/* translators: %s: date and time */
        sprintf(__('Last successful upload: %s', 'patcherly'), data.last_upload_at));
    }
    lines.push('');
    if (data.consent === 'off') {
      lines.push(__('Site context collection is Off - nothing is collected or uploaded.', 'patcherly'));
      return lines.join('\n');
    }
    if (data.consent === 'pending') {
      lines.push(__('No consent tier selected yet - choose Full, Minimal, or Off in Advanced settings.', 'patcherly'));
      return lines.join('\n');
    }
    if (data.site && data.site.context) {
      lines.push('=== ' + (data.site.label || __('On this site', 'patcherly')) + ' ===');
      lines.push(JSON.stringify(data.site.context, null, 2));
      lines.push('');
    }
    if (data.patcherly) {
      if (data.patcherly.empty) {
        lines.push('=== ' + (data.patcherly.label || __('Stored on Patcherly', 'patcherly')) + ' ===');
        lines.push(data.patcherly.message || __('No context uploaded yet.', 'patcherly'));
      } else {
        lines.push('=== ' + (data.patcherly.label || __('Stored on Patcherly', 'patcherly')) + ' ===');
        if (data.patcherly.updated_at) {
          lines.push(/* translators: %s: date and time */
            sprintf(__('Updated: %s', 'patcherly'), data.patcherly.updated_at));
        }
        lines.push(JSON.stringify({
          context_type: data.patcherly.context_type,
          context_data: data.patcherly.context_data,
          server_context: data.patcherly.server_context,
          collected_at: data.patcherly.collected_at,
          updated_at: data.patcherly.updated_at
        }, null, 2));
      }
    } else if (data.patcherly_error) {
      lines.push(/* translators: %s: error message */
        sprintf(__('Could not read stored copy from Patcherly: %s', 'patcherly'), data.patcherly_error));
    } else if (!patcherly_oauth_is_paired_guess()) {
      lines.push(__('Pair this site to also see the last copy stored on Patcherly.', 'patcherly'));
    }
    return lines.join('\n');
  }

  function patcherly_oauth_is_paired_guess() {
    var panel = $('patcherly-status-panel');
    return !!(panel && panel.getAttribute('data-patcherly-paired') === '1');
  }

  async function loadSiteContextSnapshot(opts) {
    var panel = $('patcherly-site-context-panel');
    var statusEl = $('patcherly-site-context-status');
    var bodyEl = $('patcherly-site-context-body');
    if (!panel || !statusEl || !bodyEl) return;
    var token = ++siteContextLoadToken;
    statusEl.textContent = __('Loading…', 'patcherly');
    bodyEl.hidden = true;
    bodyEl.textContent = '';
    try {
      var r = await fetch(withAdminNonce(ajaxurl + '?action=patcherly_get_site_context_snapshot'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      var j = await r.json();
      if (token !== siteContextLoadToken) return;
      if (j.success === false) {
        throw new Error(j.data && (j.data.error || j.data.message) ? (j.data.error || j.data.message) : __('Request failed', 'patcherly'));
      }
      var data = j.data || j;
      statusEl.textContent = /* translators: %s: date and time */
        sprintf(__('Snapshot loaded at %s.', 'patcherly'), (new Date()).toLocaleString());
      bodyEl.textContent = formatContextSnapshot(data);
      bodyEl.hidden = false;
      if (opts && opts.scroll) {
        try { panel.scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch (_) {}
      }
    } catch (err) {
      if (token !== siteContextLoadToken) return;
      statusEl.textContent = /* translators: %s: error message */
        sprintf(__('Could not load context snapshot: %s', 'patcherly'), (err && err.message) || __('Unknown error', 'patcherly'));
      bodyEl.hidden = true;
    }
  }

  function openSiteContextPanel() {
    var panel = $('patcherly-site-context-panel');
    if (!panel) return;
    panel.open = true;
    loadSiteContextSnapshot({ scroll: true });
  }

  function submitWpconfigApply() {
    var applyCfg = cfg.wpconfigApply || {};
    var postUrl = applyCfg.postUrl || '';
    if (!postUrl) return;
    var wrap = document.getElementById('patcherly-advanced-rescue-wpconfig');
    var fieldName = applyCfg.autowriteField || 'patcherly_rescue_wpconfig_autowrite';
    var cb = wrap && wrap.querySelector('input[name="' + fieldName + '"]');
    var form = document.createElement('form');
    form.method = 'post';
    form.action = postUrl;
    form.style.display = 'none';
    function addHidden(name, value) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = name;
      input.value = value;
      form.appendChild(input);
    }
    addHidden('action', 'patcherly_rescue_apply_wpconfig');
    if (applyCfg.nonce) addHidden('_wpnonce', applyCfg.nonce);
    addHidden(fieldName, (cb && cb.checked) ? '1' : '0');
    document.body.appendChild(form);
    form.submit();
  }

  function submitRootHtaccessApply() {
    var applyCfg = cfg.rootHtaccessApply || {};
    var postUrl = applyCfg.postUrl || '';
    if (!postUrl) return;
    var wrap = document.getElementById('patcherly-advanced-storage-hardening');
    var fieldName = applyCfg.autowriteField || 'patcherly_root_htaccess_autowrite';
    var cb = wrap && wrap.querySelector('input[name="' + fieldName + '"]');
    var form = document.createElement('form');
    form.method = 'post';
    form.action = postUrl;
    form.style.display = 'none';
    function addHidden(name, value) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = name;
      input.value = value;
      form.appendChild(input);
    }
    addHidden('action', 'patcherly_rescue_apply_root_htaccess');
    if (applyCfg.nonce) addHidden('_wpnonce', applyCfg.nonce);
    addHidden(fieldName, (cb && cb.checked) ? '1' : '0');
    document.body.appendChild(form);
    form.submit();
  }

  function submitBackupPurge() {
    var purgeCfg = cfg.backupPurge || {};
    var postUrl = purgeCfg.postUrl || '';
    if (!postUrl) return;
    var msg = purgeCfg.confirm || 'Delete all file backups? Rollback will no longer be possible.';
    if (!window.confirm(msg)) return;
    var form = document.createElement('form');
    form.method = 'post';
    form.action = postUrl;
    form.style.display = 'none';
    function addHidden(name, value) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = name;
      input.value = value;
      form.appendChild(input);
    }
    addHidden('action', 'patcherly_purge_backups');
    if (purgeCfg.nonce) addHidden('_wpnonce', purgeCfg.nonce);
    document.body.appendChild(form);
    form.submit();
  }

  function bind(){
    var t = $('patcherly-form-test'); if (t) t.addEventListener('submit', testConnection);

    var applyWpconfigBtn = $('patcherly-btn-apply-wpconfig');
    if (applyWpconfigBtn) {
      applyWpconfigBtn.addEventListener('click', function (e) {
        e.preventDefault();
        submitWpconfigApply();
      });
    }

    var applyRootHtaccessBtn = $('patcherly-btn-apply-root-htaccess');
    if (applyRootHtaccessBtn) {
      applyRootHtaccessBtn.addEventListener('click', function (e) {
        e.preventDefault();
        submitRootHtaccessApply();
      });
    }

    var purgeBackupsBtn = $('patcherly-btn-purge-backups');
    if (purgeBackupsBtn) {
      purgeBackupsBtn.addEventListener('click', function (e) {
        e.preventDefault();
        submitBackupPurge();
      });
    }

    var resyncBtn = $('patcherly-btn-force-resync');
    if (resyncBtn) {
      resyncBtn.addEventListener('click', async function(e) {
        e.preventDefault();
        showDiagResult('resync', 'info', __('Resyncing…', 'patcherly'));
        try {
          var r = await fetch(withAdminNonce(ajaxurl + '?action=patcherly_force_resync'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
          });
          if (!r.ok) {
            var parsed = await parseFailure(r);
            throw apiDownError(parsed);
          }
          var j = await r.json();
          if (j.success === false) {
            showDiagResult('resync', 'fail', j.message || __('Unknown error', 'patcherly'));
          } else {
            showDiagResult('resync', 'ok', __('Resync completed successfully', 'patcherly'));
            if (window.PatcherlyStatus) refreshAllStatus();
          }
        } catch(err) {
          var down = (err && err.isApiDown) || isFetchTransportError(err);
          var msg = down
            ? copy('err_api_down', 'We couldn\'t reach the Patcherly API. The service may be temporarily down - please try again in a few minutes.')
            : ((err && err.message) || __('Unknown error', 'patcherly'));
          showDiagResult('resync', 'fail', msg, { contact: down });
        }
      });
    }

    var debugBtn = $('patcherly-btn-debug-endpoints');
    if (debugBtn) {
      debugBtn.addEventListener('click', async function(e) {
        e.preventDefault();
        showDiagResult('endpoints', 'info', __('Fetching…', 'patcherly'));
        try {
          var r = await fetch(withAdminNonce(ajaxurl + '?action=patcherly_debug_endpoints'), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
          });
          if (!r.ok) {
            var parsed = await parseFailure(r);
            throw apiDownError(parsed);
          }
          var j = await r.json();
          showDiagResult('endpoints', 'ok', JSON.stringify(j, null, 2), { code: true });
        } catch(err) {
          var down = (err && err.isApiDown) || isFetchTransportError(err);
          var msg = down
            ? copy('err_api_down', 'We couldn\'t reach the Patcherly API. The service may be temporarily down - please try again in a few minutes.')
            : ((err && err.message) || __('Unknown error', 'patcherly'));
          showDiagResult('endpoints', 'fail', msg, { contact: down });
        }
      });
    }

    // Anchored deep-link from Connector Status → "Context sharing" row.
    // We intercept the click so the page doesn't jump to a non-existent
    // fragment; openAdvancedSetting() pops <details> open and scrolls.
    document.addEventListener('click', function(e){
      var showCtx = e.target && e.target.closest ? e.target.closest('[data-patcherly-show-context]') : null;
      if (showCtx) {
        e.preventDefault();
        openSiteContextPanel();
        return;
      }
      var link = e.target && e.target.closest ? e.target.closest('[data-patcherly-open-advanced]') : null;
      if (!link) return;
      e.preventDefault();
      openAdvancedSetting(link.getAttribute('data-patcherly-open-advanced') || '');
    });

    var ctxPanel = $('patcherly-site-context-panel');
    if (ctxPanel) {
      ctxPanel.addEventListener('toggle', function(){
        if (ctxPanel.open && !ctxPanel.getAttribute('data-patcherly-loaded')) {
          ctxPanel.setAttribute('data-patcherly-loaded', '1');
          loadSiteContextSnapshot({ scroll: false });
        }
      });
    }

    initPauseSiteCard();

    var hash = window.location.hash ? window.location.hash.replace(/^#/, '') : '';
    if (hash === 'patcherly-advanced-context-consent') {
      openAdvancedSetting('context-consent');
    } else if (hash === 'patcherly-advanced-rescue-mu') {
      openAdvancedSetting('rescue-mu');
    }
  }

  function formatPauseUntil(iso) {
    if (!iso) return '';
    try {
      var d = new Date(iso);
      if (isNaN(d.getTime())) return String(iso);
      return d.toLocaleString();
    } catch (_) {
      return String(iso);
    }
  }

  function paintPauseSiteCard(data) {
    var toggle = $('patcherly-pause-site-toggle');
    var status = $('patcherly-pause-site-status');
    if (!toggle || !status) return;
    // wp_localize_script stringifies booleans ("1"/""), so never use === true.
    var oauthOk = !!cfg.oauthConnected;
    if (!oauthOk) {
      toggle.checked = false;
      toggle.disabled = true;
      status.textContent = __('Connect with Patcherly on Home before you can Pause this site.', 'patcherly');
      return;
    }
    var pmActive = data && data.protection_mode_active === true;
    var pauseOn = data && data.pause_site_active === true;
    var until = data && data.protection_mode_until ? String(data.protection_mode_until) : '';
    if (pmActive && !pauseOn) {
      toggle.checked = true;
      toggle.disabled = true;
      status.textContent = __('Protection mode is active from the dashboard. Release it on Sites - this toggle only controls Pause site.', 'patcherly');
      return;
    }
    toggle.disabled = false;
    toggle.checked = !!pauseOn;
    if (pauseOn) {
      status.textContent = until
        ? __('Paused until %s. Uncheck to resume early.', 'patcherly').replace('%s', formatPauseUntil(until))
        : __('Paused. Uncheck to resume early.', 'patcherly');
    } else {
      status.textContent = __('Off. Turn on before a deploy so Patcherly skips detection and fixes for 4 hours.', 'patcherly');
    }
  }

  function postPauseSite(on) {
    var fd = new FormData();
    fd.set('action', 'patcherly_connector_modes');
    fd.set('_ajax_nonce', cfg.adminNonce || '');
    fd.set('pause_site', on ? '1' : '0');
    return fetch(typeof ajaxurl !== 'undefined' ? ajaxurl : '', { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) {
        return r.json().then(function (j) { return { ok: r.ok, status: r.status, j: j }; });
      });
  }

  function loadPauseSiteFromStatus() {
    var fd = new FormData();
    fd.set('action', 'patcherly_connector_status');
    fd.set('_ajax_nonce', cfg.adminNonce || '');
    var url = typeof ajaxurl !== 'undefined' ? ajaxurl : '';
    return fetch(withAdminNonce(url + (url.indexOf('?') === -1 ? '?' : '&') + 'force=1'), {
      method: 'POST',
      body: fd,
      credentials: 'same-origin'
    }).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, j: j }; });
    });
  }

  function initPauseSiteCard() {
    var toggle = $('patcherly-pause-site-toggle');
    var status = $('patcherly-pause-site-status');
    if (!toggle || !status) return;

    loadPauseSiteFromStatus().then(function (res) {
      var payload = (res.j && (res.j.data || res.j)) || {};
      if (!res.ok || (res.j && res.j.success === false && payload.pause_site_active === undefined)) {
        paintPauseSiteCard(null);
        if (cfg.oauthConnected) {
          status.textContent = __('Could not load Pause status. Refresh the page and try again.', 'patcherly');
        }
        return;
      }
      paintPauseSiteCard(payload);
    }).catch(function () {
      paintPauseSiteCard(null);
      if (cfg.oauthConnected) {
        status.textContent = __('Could not load Pause status. Refresh the page and try again.', 'patcherly');
      }
    });

    if (toggle._patcherlyPauseBound) return;
    toggle._patcherlyPauseBound = true;
    toggle.addEventListener('change', function () {
      var wantOn = !!toggle.checked;
      toggle.disabled = true;
      status.textContent = wantOn
        ? __('Pausing site…', 'patcherly')
        : __('Resuming…', 'patcherly');
      postPauseSite(wantOn).then(function (res) {
        var data = (res.j && (res.j.data || res.j)) || {};
        if (!res.ok || (res.j && res.j.success === false)) {
          toggle.checked = !wantOn;
          toggle.disabled = false;
          var err = (data && data.error) || __('Could not update Pause site', 'patcherly');
          status.textContent = typeof err === 'string' ? err : JSON.stringify(err);
          return;
        }
        paintPauseSiteCard(data);
        if (window.PatcherlyStatus && typeof window.PatcherlyStatus.refresh === 'function') {
          try { window.PatcherlyStatus.refresh(); } catch (_) { /* ignore */ }
        }
      }).catch(function () {
        toggle.checked = !wantOn;
        toggle.disabled = false;
        status.textContent = __('Could not update Pause site', 'patcherly');
      });
    });
  }

  if (document.readyState === 'complete') { initStatus(); bind(); }
  else { window.addEventListener('load', function(){ initStatus(); bind(); }); }
})();
