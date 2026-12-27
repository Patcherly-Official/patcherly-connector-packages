(function(){
  if (window.PatcherlyStatus) return;
  var __ = wp.i18n.__, _n = wp.i18n._n, sprintf = wp.i18n.sprintf;
  function setText(el, text){ if(el) el.textContent = text; }
  function setHTML(el, html){ if(el) el.innerHTML = html; }
  // Pull the shared admin AJAX nonce from whichever page-level localized
  // config object exists. Avoids a third localize call dedicated to status.
  function adminNonce(){
    var s = window.PATCHERLY_SETTINGS;
    var e = window.PATCHERLY_ERRORS;
    var h = window.PATCHERLY_HOME;
    var o = window.PATCHERLY_OAUTH;
    return (s && s.adminNonce) || (h && h.adminNonce) || (o && o.adminNonce) || (e && e.adminNonce) || '';
  }
  function withAdminNonce(url){
    var n = adminNonce();
    if (!n) return url;
    return url + (url.indexOf('?') === -1 ? '?' : '&') + '_ajax_nonce=' + encodeURIComponent(n);
  }

  // Inline formatters for the minimal ConnectorStatus shape (kept inline - only four labels).
  // The OAuth row used to surface 'expiring' as a scary yellow badge that made
  // operators think they had to manually reconnect before some deadline. In
  // reality the bundle is auto-rotated inside the plugin's `sign_request()` ->
  // `maybe_refresh_oauth_bundle()` path on every signed call to Patcherly: as
  // soon as the access token gets within 30 s of `expires_at` the refresh_token
  // is used to mint a new bundle, and the rotation is invisible to the
  // operator. The only state that actually requires manual reconnection is
  // 'expired' (which means the refresh_token itself was revoked or aged out),
  // so we collapse 'active' and 'expiring' into one reassuring "Active
  // (auto-renews ...)" line.
  function formatOAuth(status, expiresIso) {
    if (status === 'active' || status === 'expiring') {
      // Both states are the SAME from the operator's POV -- the next signed call
      // either keeps using the current bundle ('active') or transparently mints a
      // new one ('expiring' = within the 30 s rotation window). We never want to
      // signal "you must reconnect" here.
      return expiresIso
        /* translators: %s: date and time */
        ? sprintf(__('Active (auto-renews before %s)', 'patcherly'), formatDate(expiresIso))
        : __('Active (auto-renews on the next signed call to Patcherly)', 'patcherly');
    }
    if (status === 'expired')  return __('Expired - use Re-Connect Account to pair again', 'patcherly');
    // 'unknown' means the server didn't see or accept a bearer. Pre-fix this
    // rendered as the misleading 'Not paired', which lied to operators whose
    // local bundle was intact but whose bearer had been revoked / expired
    // server-side between the WP-side auto-refresh and the verify call.
    // The new copy makes the distinction the operator can actually act on.
    if (status === 'unknown')  return __('Connection unverified - click Refresh, or disconnect and Connect again', 'patcherly');
    return status || ' - ';
  }
  function formatTargetStatus(status) {
    if (status === 'active')   return ''; // success - no badge needed beyond the name
    if (status === 'removed')  return ' ' + __('(removed on Patcherly)', 'patcherly');
    return '';
  }
  function formatPluginVersion(cur, latest, outdated) {
    if (!cur) return ' - ';
    var curS = String(cur).trim();
    var latestS = latest ? String(latest).trim() : '';
    /* translators: %s: installed version */
    var upToDate = sprintf(__('%s - up to date', 'patcherly'), curS);
    // Live plugin version (stamped by PHP) can be newer than the API's stale
    // last_reported row used to compute plugin_outdated - never claim an
    // update is available when installed already matches latest.
    if (latestS && curS === latestS) return upToDate;
    if (latestS && outdated === true)  {
      /* translators: 1: installed version, 2: latest version */
      return sprintf(__('%1$s - update available (latest %2$s)', 'patcherly'), curS, latestS);
    }
    if (latestS && outdated === false) return upToDate;
    return curS;
  }
  function formatRescue(rescue) {
    if (!rescue || typeof rescue !== 'object') return ' - ';
    var parts = [];
    if (rescue.mu_installed) parts.push(__('MU-plugin installed', 'patcherly'));
    else if (rescue.mu_install_failed) parts.push(__('MU-plugin install failed', 'patcherly'));
    else parts.push(__('MU-plugin not installed', 'patcherly'));
    // present = Patcherly snippet; manual = site already logs — both mean logging is ready.
    var boot = String(rescue.wp_config_bootstrap || '').trim().toLowerCase();
    if (boot === 'present' || boot === 'manual') parts.push(__('Error logging ready', 'patcherly'));
    else if (boot === 'unreadable') parts.push(__('wp-config unreadable', 'patcherly'));
    else if (boot) parts.push(__('Error logging not set up', 'patcherly'));
    if (rescue.emergency_log_writable) parts.push(__('Emergency log writable', 'patcherly'));
    else parts.push(__('Emergency log not writable', 'patcherly'));
    if (rescue.last_rescue_poll_at) {
      /* translators: %s: date and time */
      parts.push(sprintf(__('last poll %s', 'patcherly'), formatDate(rescue.last_rescue_poll_at)));
    }
    return parts.join(' · ');
  }
  function formatTestMode(enabled, expiresIso) {
    if (enabled === true) {
      return expiresIso
        /* translators: %s: date and time */
        ? sprintf(__('On - window closes %s', 'patcherly'), formatDate(expiresIso))
        : __('On', 'patcherly');
    }
    // 'Off' state is rendered separately (renderTestModeOff) so the
    // "Patcherly dashboard" portion can be wrapped in a real <a> tag
    // that opens /targets in a new tab. This function only returns the
    // 'On' label; the 'Off' caller handles its own HTML.
    /* translators: %s: "Patcherly dashboard", shown as a link */
    return sprintf(__('Off - open from %s to send a sample event.', 'patcherly'), __('Patcherly dashboard', 'patcherly'));
  }
  // Renders the Test Mode 'Off' cell with the "Patcherly dashboard" words
  // wrapped in a real anchor that deep-links to /targets in a new tab.
  // Falls back to plain text if no dashboard URL is available so the
  // operator at least sees the prose even if the panel was rendered by an
  // older PHP build that didn't stamp `data-patcherly-dashboard-url`.
  function renderTestModeOff(cell, dashboardUrl) {
    if (!cell) return;
    if (!dashboardUrl) {
      cell.textContent = formatTestMode(false);
      return;
    }
    cell.textContent = '';
    /* translators: %s: "Patcherly dashboard", shown as a link */
    var prose = __('Off - open from %s to send a sample event.', 'patcherly').split('%s');
    cell.appendChild(document.createTextNode(prose[0]));
    var a = document.createElement('a');
    a.href = dashboardUrl.replace(/\/+$/, '') + '/targets';
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = __('Patcherly dashboard', 'patcherly');
    cell.appendChild(a);
    cell.appendChild(document.createTextNode(prose[1] || ''));
  }
  function formatDate(iso) {
    if (!iso) return '';
    try { return (new Date(iso)).toLocaleString(); }
    catch (_) { return iso; }
  }
  function badge(text, kind) {
    var cls = 'patcherly-status-badge patcherly-status-badge--' + (kind || 'neutral');
    var el = document.createElement('span');
    el.className = cls;
    el.textContent = text;
    return el.outerHTML;
  }

  var ZAP_SVG = '<span class="patcherly-entitlement-zap" aria-hidden="true"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg></span>';

  function mergeUniquePaths() {
    var out = [];
    var seen = {};
    for (var i = 0; i < arguments.length; i++) {
      var list = arguments[i];
      if (!Array.isArray(list)) continue;
      for (var j = 0; j < list.length; j++) {
        var p = String(list[j] || '').trim();
        if (!p || seen[p]) continue;
        seen[p] = true;
        out.push(p);
      }
    }
    return out;
  }

  function formatPathSummary(paths, maxShow) {
    var list = Array.isArray(paths) ? paths.filter(function(p){ return String(p || '').trim() !== ''; }) : [];
    if (!list.length) return __('None', 'patcherly');
    var limit = typeof maxShow === 'number' ? maxShow : 3;
    var shown = list.slice(0, limit);
    var text = shown.join(', ');
    if (list.length > shown.length) {
      /* translators: %d: how many more paths there are */
      text += ' ' + sprintf(__('(+%d more)', 'patcherly'), list.length - shown.length);
    }
    return text;
  }

  function renderPathList(parent, paths) {
    var list = Array.isArray(paths) ? paths.filter(function(p){ return String(p || '').trim() !== ''; }) : [];
    if (!list.length) {
      var empty = document.createElement('span');
      empty.className = 'patcherly-status-path-empty';
      empty.textContent = __('None', 'patcherly');
      parent.appendChild(empty);
      return;
    }
    var ul = document.createElement('ul');
    ul.className = 'patcherly-status-path-list';
    /* translators: %d: number of paths */
    ul.setAttribute('title', sprintf(_n('%d path', '%d paths', list.length, 'patcherly'), list.length));
    for (var i = 0; i < list.length; i++) {
      var li = document.createElement('li');
      li.textContent = String(list[i]);
      ul.appendChild(li);
    }
    parent.appendChild(ul);
  }

  function appendCustomizeButton(wrap, opts) {
    var entitled = !!(opts && opts.entitled);
    var customizeUrl = (opts && opts.customizeUrl) || '';
    var upgradeUrl = (opts && opts.upgradeUrl) || '';
    var href = entitled ? customizeUrl : upgradeUrl;
    if (!href) return;
    var a = document.createElement('a');
    a.className = 'button button-secondary patcherly-status-customize-btn';
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.title = entitled
      ? ((opts && opts.customizeTitle) || __('Customize in Patcherly dashboard', 'patcherly'))
      : ((opts && opts.upgradeTitle) || __('Upgrade to unlock', 'patcherly'));
    a.appendChild(document.createTextNode(__('Customize', 'patcherly')));
    if (!entitled) {
      a.insertAdjacentHTML('beforeend', ZAP_SVG);
    }
    wrap.appendChild(a);
  }

  function renderPathRow(cell, paths, opts) {
    if (!cell) return;
    cell.textContent = '';
    var wrap = document.createElement('div');
    wrap.className = 'patcherly-status-path-row';
    var listWrap = document.createElement('div');
    listWrap.className = 'patcherly-status-path-list-wrap';
    renderPathList(listWrap, paths);
    wrap.appendChild(listWrap);
    appendCustomizeButton(wrap, opts || {});
    cell.appendChild(wrap);
  }

  function buildFocusActionUrl(baseUrl, action) {
    if (!baseUrl) return '';
    var url = String(baseUrl);
    if (!action) return url;
    return url + (url.indexOf('?') === -1 ? '?' : '&') + 'action=' + encodeURIComponent(action);
  }

  function planCanUpgradeFromName(planName, apiFlag) {
    if (typeof apiFlag === 'boolean') {
      return apiFlag;
    }
    if (!planName) {
      return true;
    }
    var ranks = { Personal: 1, Core: 2, Pro: 3, 'Pro Plus': 4 };
    var normalized = String(planName).trim().toLowerCase();
    var rank = 0;
    Object.keys(ranks).forEach(function (label) {
      if (label.toLowerCase() === normalized) {
        rank = ranks[label];
      }
    });
    if (!rank) {
      return true;
    }
    var maxRank = 0;
    Object.keys(ranks).forEach(function (label) {
      if (ranks[label] > maxRank) {
        maxRank = ranks[label];
      }
    });
    return rank < maxRank;
  }

  function currentPlanText(planName) {
    /* translators: %s: plan name */
    return sprintf(__('Current Plan: %s', 'patcherly'), String(planName)) + ' - ';
  }

  function renderPlanCell(cell, planName, billingUrl, canUpgrade) {
    if (!cell) return;
    cell.textContent = '';
    if (!planName) {
      cell.textContent = ' - ';
      return;
    }
    canUpgrade = planCanUpgradeFromName(planName, canUpgrade);
    cell.appendChild(document.createTextNode(currentPlanText(planName)));
    if (billingUrl) {
      var a = document.createElement('a');
      a.href = billingUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = __('Billing', 'patcherly');
      a.title = canUpgrade
        ? __('View billing and upgrade for more limits and features', 'patcherly')
        : __('View billing and manage your subscription', 'patcherly');
      cell.appendChild(a);
      if (canUpgrade) {
        cell.appendChild(document.createTextNode(' ' + __('(upgrade for more limits & features)', 'patcherly')));
      }
    } else if (canUpgrade) {
      cell.appendChild(document.createTextNode(__('(upgrade for more limits & features)', 'patcherly')));
    }
  }

  function updateOAuthPlanLine(planName, billingUrl, canUpgrade) {
    var el = document.getElementById('patcherly-oauth-plan');
    if (!el) return;
    if (!planName) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    canUpgrade = planCanUpgradeFromName(planName, canUpgrade);
    el.hidden = false;
    el.textContent = '';
    el.appendChild(document.createTextNode(currentPlanText(planName)));
    if (billingUrl) {
      var a = document.createElement('a');
      a.href = billingUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = __('Billing', 'patcherly');
      a.title = canUpgrade
        ? __('View billing and upgrade for more limits and features', 'patcherly')
        : __('View billing and manage your subscription', 'patcherly');
      el.appendChild(a);
      if (canUpgrade) {
        el.appendChild(document.createTextNode(' ' + __('(upgrade for more limits & features)', 'patcherly')));
      }
    }
  }

  // Mirrors the placeholder PHP renders into HMAC / Workspace / Site /
  // Last connected / Test Mode rows when the site is unpaired (see
  // ``render_status_module``). Kept in sync by the connector-status-shape
  // test so a copy drift on one side fails CI immediately.
  var UNPAIRED_PLACEHOLDER = __('Not connected yet. Connect on Home to load status.', 'patcherly');

  window.PatcherlyStatus = {
    init: function(prefix, serverUrl){
      if (!window.__PATCHERLY_STATUS__) window.__PATCHERLY_STATUS__ = {};
      // Idempotent: self-boot + leftover settings initStatus must not double-bind Refresh.
      if (window.__PATCHERLY_STATUS__[prefix] && window.__PATCHERLY_STATUS__[prefix]._inited) {
        return;
      }
      var $ = function(id){ return document.getElementById(prefix + id); };
      var els = {
        api:            $('-api-status'),
        pluginVersion:  $('-plugin-version'),
        oauth:          $('-oauth'),
        hmac:           $('-hmac'),
        tenant:         $('-tenant'),
        plan:           $('-plan'),
        target:         $('-target'),
        lastConnected:  $('-last-connected'),
        rescue:         $('-rescue'),
        testMode:       $('-test-mode'),
        dryRun:         $('-dry-run'),
        monitoredPaths: $('-monitored-paths'),
        excludedPaths:  $('-excluded-paths'),
        patchExclusions:$('-patch-exclusions'),
        meta:           $('-status-meta'),
        btn:            $('-status-refresh'),
        panel:          $('-status-panel')
      };
      if (!els.panel) return;
      if (!serverUrl && els.panel.getAttribute) {
        serverUrl = els.panel.getAttribute('data-patcherly-url') || '';
      }
      // Read paired-state once at init from the data attribute PHP stamped on
      // the panel. Lets the JS distinguish "user has not paired yet"
      // (preserve server-rendered placeholders, only update the API row from
      // an explicit Refresh probe) from "paired and we expect live data".
      var initialPaired = els.panel && els.panel.getAttribute('data-patcherly-paired') === '1';
      // Dashboard URL is server-derived (api.* -> app.*, apidev.* -> appdev.*)
      // and stamped onto the panel by render_status_module() so renderTestModeOff
      // can deep-link to /targets without duplicating the host-rewrite logic
      // in JS or requiring a separate localize call.
      var dashboardUrl = (els.panel && els.panel.getAttribute('data-patcherly-dashboard-url')) || '';
      var isRefreshing = false;

      // Wipe the table only when we actually have a paired site whose
      // round-trip failed - for unpaired sites we leave PHP's server-rendered
      // "Site not connected yet, pair it..." copy in place so the operator
      // gets the helpful hint instead of a wall of em-dashes.
      function clearTable(message) {
        setText(els.api, ' - ');
        setText(els.pluginVersion, ' - ');
        setText(els.oauth, ' - ');
        setText(els.hmac, ' - ');
        setText(els.tenant, ' - ');
        setText(els.plan, ' - ');
        setText(els.target, ' - ');
        setText(els.lastConnected, ' - ');
        setText(els.rescue, ' - ');
        renderTestModeOff(els.testMode, dashboardUrl);
        setText(els.monitoredPaths, ' - ');
        setText(els.excludedPaths, ' - ');
        setText(els.patchExclusions, ' - ');
        setText(els.meta, message || __('Not checked yet.', 'patcherly'));
      }

      // Refresh the unpaired panel without trashing the server-rendered
      // placeholders. Only the API row + meta line are touched; the OAuth
      // row gets the right message for the actual failure mode, every other
      // row keeps the UNPAIRED_PLACEHOLDER copy.
      function renderUnpaired(payload) {
        // PHP's ajax_smart_connect sets `reason` to:
        //   - 'never_paired'   : no local OAuth bundle
        //   - 'refresh_failed' : auth death / revoked refresh chain
        //   - 'soft_hold'      : transient refresh exhaustion (bundle kept)
        var reason = (payload && payload.reason) || 'never_paired';
        var oauthLabel = (reason === 'refresh_failed')
          ? __('Connection lost - please reconnect', 'patcherly')
          : (reason === 'soft_hold')
            ? __('Reconnecting…', 'patcherly')
            : __('Not connected', 'patcherly');
        setHTML(els.oauth, badge(oauthLabel, reason === 'soft_hold' ? 'info' : 'warn'));
        // Don't overwrite Plugin version: PHP rendered the real version from
        // the plugin header and we want that visible regardless of pairing.
        setText(els.hmac, UNPAIRED_PLACEHOLDER);
        setText(els.tenant, UNPAIRED_PLACEHOLDER);
        setText(els.plan, UNPAIRED_PLACEHOLDER);
        setText(els.target, UNPAIRED_PLACEHOLDER);
        setText(els.lastConnected, UNPAIRED_PLACEHOLDER);
        setText(els.rescue, UNPAIRED_PLACEHOLDER);
        setText(els.testMode, UNPAIRED_PLACEHOLDER);
        setText(els.monitoredPaths, UNPAIRED_PLACEHOLDER);
        setText(els.excludedPaths, UNPAIRED_PLACEHOLDER);
        setText(els.patchExclusions, UNPAIRED_PLACEHOLDER);
        if (window.PatcherlyHome && typeof window.PatcherlyHome.applyStatusModes === 'function') {
          window.PatcherlyHome.applyStatusModes({ dry_run: false, ingest_test_enabled: false });
        }

        // The API row is the one piece of live data we *do* fetch for an
        // unpaired site, but only when the user clicked Refresh (server
        // gates the probe on POST['probe_health']=1 - see ajax_smart_connect).
        if (payload && typeof payload.api_ok === 'boolean') {
          setHTML(els.api, payload.api_ok ? badge(__('Reachable', 'patcherly'), 'ok') : badge(__('Unavailable', 'patcherly'), 'err'));
          var cacheNote = payload.api_cache_hit ? ' ' + __('(cached)', 'patcherly') : '';
          var when = payload.api_probed_at ? (' (' + formatDate(payload.api_probed_at) + ')') : '';
          var detail = payload.api_ok ? (__('Patcherly API reachable', 'patcherly') + when + cacheNote)
                                      : (__('Patcherly API unavailable', 'patcherly') + when + (payload.api_error ? ' - ' + payload.api_error : ''));
          setText(els.meta, detail + '. ' + (payload.message || __('Pair this site to run the full diagnostics.', 'patcherly')));
        } else {
          // No probe was requested this round (auto-load) - leave API as the
          // server-rendered " - " and surface the helpful "click Refresh" hint
          // in the meta line.
          setText(els.api, ' - ');
          setText(els.meta, payload && payload.message ? payload.message : __('Not connected. Use Connect with Patcherly on Home.', 'patcherly'));
        }
      }

      async function refresh(opts){
        if (isRefreshing) return;
        isRefreshing = true;
        var isManual = !!(opts && opts.manual);
        if (!serverUrl){ setText(els.meta, __('No Patcherly Server URL configured.', 'patcherly')); isRefreshing = false; return; }
        // Every check goes through admin-ajax → ajax_smart_connect; never directly to the Patcherly
        // host. Pinned by tests/test-no-phone-home-before-pairing.php.
        if (typeof ajaxurl === 'undefined') {
          setText(els.meta, __('WordPress admin-ajax not available.', 'patcherly'));
          isRefreshing = false;
          return;
        }
        // Don't blank the meta line for the silent auto-load on an unpaired
        // site - the PHP-rendered "Not connected. Use the Connect button…"
        // hint is more useful than a transient "Connecting…" flicker.
        if (initialPaired || isManual) {
          setText(els.meta, __('Connecting…', 'patcherly'));
        }
        try{
          // Manual click opts in to a public /health/summary probe so the
          // unpaired operator can confirm "is the Patcherly API up?"
          // without pairing first. Auto-load stays silent (no probe param).
          var url = ajaxurl + '?action=patcherly_smart_connect';
          var body = isManual ? 'probe_health=1' : '';
          var r = await fetch(withAdminNonce(url), {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: body
          });
          if(!r.ok) throw new Error('HTTP '+r.status);
          var j = await r.json();

          if (j.success === false) {
            if (j.step === 'auth_incomplete') {
              setHTML(els.oauth, badge(__('Connection unverified', 'patcherly'), 'warn'));
              setText(els.meta, j.message || __('Refresh status on Home.', 'patcherly'));
              if (window.PatcherlyHome) {
                if (window.PatcherlyHome.renderMetricsStatusIncomplete) {
                  window.PatcherlyHome.renderMetricsStatusIncomplete();
                }
                window.PatcherlyHome.renderUsageBar(null);
                window.PatcherlyHome.renderRecentErrors(null);
                window.PatcherlyHome.renderAudit(null);
              }
              return;
            }
            if (j.step === 'need_oauth') {
              renderUnpaired(j);
              if (window.PatcherlyHome) {
                if (window.PatcherlyHome.renderMetricsUnpaired) {
                  window.PatcherlyHome.renderMetricsUnpaired();
                }
                window.PatcherlyHome.renderUsageBar(null);
                window.PatcherlyHome.renderRecentErrors(null);
                window.PatcherlyHome.renderAudit(null);
                if (typeof window.PatcherlyHome.applyStatusModes === 'function') {
                  window.PatcherlyHome.applyStatusModes({ dry_run: false, ingest_test_enabled: false });
                }
              }
              return;
            }
            throw new Error(j.message || __('Connection failed', 'patcherly'));
          }

          var data = j.data || j;

          if (!data.tenant_id && initialPaired) {
            setHTML(els.oauth, badge(__('Connection unverified', 'patcherly'), 'warn'));
            setText(els.meta, __('Refresh status on Home.', 'patcherly'));
            if (window.PatcherlyHome) {
              if (window.PatcherlyHome.renderMetricsStatusIncomplete) {
                window.PatcherlyHome.renderMetricsStatusIncomplete();
              }
              if (typeof window.PatcherlyHome.renderRecentErrors === 'function') {
                window.PatcherlyHome.renderRecentErrors(null);
              }
              if (typeof window.PatcherlyHome.renderAudit === 'function') {
                window.PatcherlyHome.renderAudit(null);
              }
            }
            return;
          }

          // API reachability - single boolean from the server.
          setHTML(els.api, data.api_ok ? badge(__('Reachable', 'patcherly'), 'ok') : badge(__('Unavailable', 'patcherly'), 'err'));

          // Plugin version vs latest released. data.plugin_version is
          // injected server-side in ajax_smart_connect (the API itself
          // doesn't know the LOCAL plugin version). If a future refactor
          // forgets that injection we'd flip the PHP-rendered version to
          // ' - ' the moment the first refresh resolves -- defensive guard:
          // only overwrite the cell when we have a real value.
          if (data.plugin_version) {
            setText(els.pluginVersion, formatPluginVersion(data.plugin_version, data.plugin_latest_version, data.plugin_outdated));
          }

          // OAuth posture (active / expiring / expired / unknown).
          // 'expiring' is INTENTIONALLY collapsed into the 'ok' bucket because the
          // plugin's sign_request() -> maybe_refresh_oauth_bundle() path auto-rotates
          // the bundle 30 s before expiry. From the operator's POV both states are
          // "Active, will silently renew on the next signed call" -- surfacing
          // 'expiring' as a 'warn' badge produced a "scary yellow alarm" UX that
          // implied manual reconnection was required, when it wasn't. Only
          // 'expired' / 'unknown' (refresh_token itself dead or no bundle at all)
          // genuinely require operator action -- those stay 'err'.
          var oauthKind = 'neutral';
          if (data.oauth_status === 'active' || data.oauth_status === 'expiring') oauthKind = 'ok';
          if (data.oauth_status === 'expired' || data.oauth_status === 'unknown') oauthKind = 'err';
          setHTML(els.oauth, badge(formatOAuth(data.oauth_status, data.oauth_expires_at), oauthKind));

          // HMAC signing - always on; we keep the row as a
          // visible reassurance to operators auditing the security posture.
          setHTML(els.hmac, data.hmac_enabled === false
            ? badge(__('Disabled', 'patcherly'), 'err')
            : badge(__('Enabled', 'patcherly'), 'ok'));

          // Workspace + Target. Workspace mirrors the Target cell's badge
          // treatment for visual parity (operators were asking "is this
          // workspace actually attached or just a placeholder?" because the
          // plain-text rendering looked like an unresolved cell vs Target's
          // green pill). 'active' tenant_status -> emerald 'ok' badge;
          // anything else (e.g. 'suspended', 'pending') stays the badge but
          // flips to 'warn' kind AND surfaces the qualifier in parens so the
          // operator sees both the name and the non-active state at once.
          if (data.tenant_name) {
            var tName = String(data.tenant_name);
            var tenantNotActive = data.tenant_status && data.tenant_status !== 'active';
            if (tenantNotActive) {
              tName += ' (' + data.tenant_status + ')';
            }
            setHTML(els.tenant, badge(tName, tenantNotActive ? 'warn' : 'ok'));
          } else {
            setText(els.tenant, ' - ');
          }

          var billingUrl = (typeof data.billing_upgrade_url === 'string' && data.billing_upgrade_url)
            || (dashboardUrl ? dashboardUrl.replace(/\/+$/, '') + '/profile?tab=billing' : '');
          var planCanUpgrade = (typeof data.tenant_plan_can_upgrade === 'boolean')
            ? data.tenant_plan_can_upgrade
            : undefined;
          renderPlanCell(els.plan, data.tenant_plan_name, billingUrl, planCanUpgrade);
          updateOAuthPlanLine(data.tenant_plan_name, billingUrl, planCanUpgrade);

          var targetLabel;
          if (data.target_status === 'removed') {
            targetLabel = (data.target_name ? String(data.target_name) + ' ' : '') + __('(removed on Patcherly)', 'patcherly');
            setHTML(els.target, badge(targetLabel, 'err'));
          } else if (data.target_name) {
            targetLabel = String(data.target_name);
            setHTML(els.target, badge(targetLabel + formatTargetStatus(data.target_status), 'ok'));
          } else {
            setText(els.target, ' - ');
          }

          setText(els.lastConnected, data.last_connected_at ? formatDate(data.last_connected_at) : ' - ');

          // Rescue posture: green when MU is active; red when off / failed;
          // amber only while opt-in is waiting on install. Never let a stale
          // mu_install_failed flag paint "active" red.
          var rescueKind = 'err';
          if (data.rescue && data.rescue.mu_installed) {
            rescueKind = 'ok';
          } else if (data.rescue && data.rescue.mu_install_failed) {
            rescueKind = 'err';
          } else if (data.rescue && data.rescue.mu_opt_in) {
            rescueKind = 'warn';
          }
          var rescueMain = els.rescue && els.rescue.querySelector
            ? els.rescue.querySelector('.patcherly-status-action-row__main')
            : null;
          if (rescueMain) {
            setHTML(rescueMain, badge(formatRescue(data.rescue), rescueKind));
          } else {
            setHTML(els.rescue, badge(formatRescue(data.rescue), rescueKind));
          }

          // Test Mode (v1.49.0). ingest_test_enabled comes from
          // /targets/connector-status; emerald ON badge when the window is
          // open, plain "Off + dashboard prompt" otherwise. Wrapped in the
          // shared badge() helper so the visual matches HMAC/OAuth posture
          // rows.
          var testEnabled = data.ingest_test_enabled === true;
          if (testEnabled) {
            setHTML(els.testMode, badge(formatTestMode(true, data.ingest_test_expires_at), 'ok'));
          } else {
            // 'Off' prose has "Patcherly dashboard" wrapped in a real
            // <a target="_blank" rel="noopener noreferrer"> deep-link to
            // /targets so the operator can jump straight to the page that
            // opens the per-target test window.
            //
            // Prefer the server-provided ``dashboard_url`` field from
            // /connector-status (added in v1.49.0 - the same actionable
            // URL the closed-window ``403 test_window_closed`` embeds in
            // its detail). Falls back to ``dashboardUrl`` read once at
            // init() from the panel data attribute (PHP-side
            // derive_dashboard_url() host-rewrite), so older API builds
            // that don't yet ship the field keep working unchanged.
            var off = (typeof data.dashboard_url === 'string' && data.dashboard_url) || dashboardUrl;
            renderTestModeOff(els.testMode, off);
          }

          // Dry-run: red Enabled badge only when ON; OFF shows em dash (no green Disabled).
          if (els.dryRun) {
            if (data.dry_run === true) {
              setHTML(els.dryRun, badge(__('Enabled', 'patcherly'), 'err'));
            } else if (initialPaired || data.target_id != null) {
              setText(els.dryRun, ' - ');
            }
          }

          var focusUrl = (typeof data.targets_focus_url === 'string' && data.targets_focus_url)
            || (data.target_id != null && dashboardUrl
              ? dashboardUrl.replace(/\/+$/, '') + '/targets?focus=' + encodeURIComponent(String(data.target_id))
              : '');
          var upgradeUrl = (typeof data.billing_upgrade_url === 'string' && data.billing_upgrade_url)
            || (dashboardUrl ? dashboardUrl.replace(/\/+$/, '') + '/profile?tab=billing' : '');

          var monitored = mergeUniquePaths(data.preset_log_paths, data.custom_log_paths);
          renderPathRow(els.monitoredPaths, monitored, {
            entitled: data.entitlement_advanced_error_monitoring === true,
            customizeUrl: buildFocusActionUrl(focusUrl, 'log-paths'),
            upgradeUrl: upgradeUrl,
            customizeTitle: __('Customize monitored logs for this site', 'patcherly'),
            upgradeTitle: __('Requires advanced_error_monitoring (Core, Pro). Upgrade to customize monitored logs.', 'patcherly')
          });

          var excluded = Array.isArray(data.exclude_paths) ? data.exclude_paths : [];
          renderPathRow(els.excludedPaths, excluded, {
            entitled: true,
            customizeUrl: buildFocusActionUrl(focusUrl, 'monitoring-exclusions'),
            upgradeUrl: upgradeUrl,
            customizeTitle: __('Customize monitoring exclusion paths for this site', 'patcherly'),
            upgradeTitle: __('Upgrade to unlock', 'patcherly')
          });

          var patchPaths = mergeUniquePaths(data.patch_exclude_defaults, data.patch_exclude_paths);
          renderPathRow(els.patchExclusions, patchPaths, {
            entitled: data.entitlement_advanced_fixes === true,
            customizeUrl: buildFocusActionUrl(focusUrl, 'patch-exclusions'),
            upgradeUrl: upgradeUrl,
            customizeTitle: __('Customize patch-only exclusion paths for this site', 'patcherly'),
            upgradeTitle: __('Requires advanced_fixes (Core, Pro). Upgrade to customize patch exclusion paths.', 'patcherly')
          });

          window.__PATCHERLY_TENANT_ID__ = (data.tenant_id != null ? String(data.tenant_id) : (window.__PATCHERLY_TENANT_ID__ || null));
          window.__PATCHERLY_TARGET_ID__ = (data.target_id != null ? String(data.target_id) : (window.__PATCHERLY_TARGET_ID__ || null));
          window.__PATCHERLY_CURRENT_TARGET_ID__ = window.__PATCHERLY_TARGET_ID__;

          try{
            if (typeof ajaxurl !== 'undefined' && (data.tenant_id != null || data.target_id != null)){
              var fd = new FormData();
              fd.set('action','patcherly_save_ids');
              if (data.tenant_id != null) fd.set('tenant_id', String(data.tenant_id));
              if (data.target_id != null) fd.set('target_id', String(data.target_id));
              fd.set('_ajax_nonce', adminNonce());
              await fetch(ajaxurl, { method:'POST', body: fd });
            }
          }catch(_){ }

          if (window.PatcherlyHome) {
            window.PatcherlyHome.renderAccountBar(data);
            window.PatcherlyHome.renderUsageBar(data);
            window.PatcherlyHome.renderMetrics(data);
            if (typeof window.PatcherlyHome.renderMonitoringLive === 'function') {
              window.PatcherlyHome.renderMonitoringLive(data);
            }
            window.PatcherlyHome.renderRecentErrors(data);
            window.PatcherlyHome.renderAudit(data);
            if (typeof window.PatcherlyHome.applyStatusModes === 'function') {
              window.PatcherlyHome.applyStatusModes(data);
            }
          }

          var successMsg = __('Connected successfully', 'patcherly');
          if (j.step === 'connected' && j.message) successMsg = j.message;
          /* translators: 1: status message, 2: date and time */
          setText(els.meta, sprintf(__('%1$s at %2$s', 'patcherly'), successMsg, (new Date()).toLocaleString()));
        }catch(e){
          var errorMsg = __('Check failed', 'patcherly');
          if (e && e.message) {
            if (e.message.indexOf('503') !== -1) errorMsg = __('Service unavailable', 'patcherly');
            else if (e.message.indexOf('502') !== -1) errorMsg = __('Bad gateway', 'patcherly');
            else if (e.message.indexOf('504') !== -1) errorMsg = __('Gateway timeout', 'patcherly');
            else if (e.message.indexOf('Failed to fetch') !== -1 || e.message.indexOf('NetworkError') !== -1) errorMsg = __('Connection failed', 'patcherly');
            else errorMsg = e.message;
          }
          // Preserve the unpaired-state placeholders on transport failure -
          // wiping them and showing " - " loses the helpful "Site not connected
          // yet, pair it..." copy the operator was looking at.
          if (initialPaired) {
            clearTable();
          }
          setHTML(els.api, badge(__('Unavailable', 'patcherly'), 'err'));
          /* translators: 1: date and time, 2: error message */
          setText(els.meta, sprintf(__('Check failed at %1$s: %2$s', 'patcherly'), (new Date()).toLocaleString(), errorMsg));
        } finally { isRefreshing = false; }
      }

      if (els.btn){ els.btn.addEventListener('click', function(ev){ ev.preventDefault(); refresh({ manual: true }); }); }
      if (document.readyState === 'complete' || document.readyState === 'interactive') {
        setTimeout(function(){ refresh({ manual: false }); }, 150);
      } else {
        window.addEventListener('load', function(){ setTimeout(function(){ refresh({ manual: false }); }, 150); });
      }
      window.__PATCHERLY_STATUS__[prefix] = { refresh: refresh, _inited: true };
    },
    refresh: function(prefix){ if (window.__PATCHERLY_STATUS__ && window.__PATCHERLY_STATUS__[prefix]) window.__PATCHERLY_STATUS__[prefix].refresh({ manual: true }); }
  };

  function bootStatusPanels(){
    if (!window.PatcherlyStatus) return;
    if (document.getElementById('patcherly-status-panel')) {
      window.PatcherlyStatus.init('patcherly', '');
    }
    if (document.getElementById('patcherly-paths-status-panel')) {
      window.PatcherlyStatus.init('patcherly-paths', '');
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootStatusPanels);
  } else {
    bootStatusPanels();
  }
})();
