=== Patcherly – Error Monitoring & Bug Fixing ===
Contributors: patcherly, shambix
Tags: debug, error log, error monitoring, fatal error, php errors
Requires at least: 5.3
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 2.15.11
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
Donate Link: https://github.com/sponsors/Patcherly-Official

Catch PHP and fatal errors on WordPress and WooCommerce 24/7. Get an AI bug fix to review, apply it with a backup, and roll back in one click.

== Description ==

**Patcherly monitors your WordPress or WooCommerce site for errors and gives you a bug fix made for your code, ready to review and apply safely in seconds.**

While the plugin is active, it quietly watches your site for the bugs that hurt most:

- A plugin update ships a broken function call on your PHP version. Checkout dies on Friday night. You're debugging at 11pm while your customers panic.

- A theme update changes something subtle and now 5% of your checkout flow errors. You're chasing your developer for days. Meanwhile, you're losing orders.

- A custom integration breaks and your customers can't access their accounts. Bad reviews roll in, your reputation takes the hit.

**This is what Patcherly finally stops.** It was built by WordPress experts with 15+ years of experience debugging and fixing these exact bugs.

Patcherly watches your site 24/7. When something breaks, it detects it instantly, proposes a fix tailored to **your** website (not some broken generic AI fix), backs up your files on **your** server, and waits for **your** approval.

You stay in control. You review the fix. You decide.
If something's wrong, the automatic checks after a patch roll it back for you, or you can roll back yourself in one click. Your site stays yours.

= What Patcherly catches =

* **"There has been a critical error on this website"** and the white screen of death, including most crashes that stop WordPress from loading.
* **PHP fatal errors, parse errors and uncaught exceptions** in plugins, themes and custom code.
* **WooCommerce errors** in checkout, cart and account pages, when they come from PHP.
* **JavaScript errors in the browser**, in the readable script files of your plugins and themes. Fixes are checked for syntax errors before a file is saved, like PHP fixes.
* **Errors after an update** of a plugin, a theme, WordPress or PHP.

PHP notices, warnings and deprecations are left out, so you see real bugs instead of a noisy debug log.

= Free to start. 30-day Pro trial included. =

Install the plugin, pair your site, and get a full 30-day Pro trial with no credit card. After that, keep the free Personal plan or subscribe. See [pricing](https://patcherly.com/pricing).

See the Patcherly dashboard in action (and the WordPress plugin dashboard is even easier to use!):

https://youtu.be/-jpXDrkCqes

> Think of it as giving yourself the superpower to fix production bugs safely and instantly, without waiting for someone else to notice or fix it for days, while the outage is costing you customers and reputation, giving you peace of mind back.

What is Patcherly about (feels familiar?):

https://youtu.be/gmdOQ8AWrQI


= How it works =

1. **Error monitoring** - Install the plugin, pair your site in 2 minutes, and Patcherly starts watching the PHP error log and JavaScript errors in the browser.
2. **AI analysis** - When an error happens, Patcherly analyzes it with full context about your site and proposes a focused fix.
3. **Bug fixing** - You review and approve. For live apply we back up your files on your server, apply the patch, and run checks (with automatic rollback if needed). On any plan, a site can open a GitHub pull request instead of (or as well as) applying on the site.

That's it. Nothing changes without your approval.

= Built on trust =

Your site files stay on your server. We never store your full source tree, database, or media. Only what's needed to fix a bug leaves your site for analysis: error details and a short code snippet. Pre-apply backups live on your infrastructure, never ours. Optional Repo Pull Requests use a GitHub App you install, with write access only to repositories you grant — not SSH or host access. Your code doesn't train AI models and we never ask for your website FTP/SSH credentials.

= Resources =

[Patcherly.com](https://patcherly.com) · [Help Center](https://help.patcherly.com) · [Security](https://patcherly.com/security) · [Privacy](https://patcherly.com/legal/privacy-policy) · [Discord](https://discord.gg/7yZkD9KNsS) 


== Installation ==

1. Install **Patcherly** from **Plugins → Add New**, or upload the `patcherly` folder to `/wp-content/plugins/`.
2. Activate the plugin.
3. Go to **Patcherly → Home**.
4. Click **Connect with Patcherly** and finish pairing.
5. Done - your site is monitored.


== Screenshots ==

1. Patcherly Home - connection status, recent activity, and metrics.
2. Errors list - live errors with severity and quick actions.
3. Patch review for a theme bug - what's being fixed, why, and approve or skip.
4. Patch review for a WooCommerce bug (inside a theme) - what's being fixed, how and why.


== Frequently Asked Questions ==

= How do I fix "There has been a critical error on this website"? =

That message means a PHP fatal error stopped the page. If Patcherly was already connected, the error is in your list with the file and line that caused it: analyze it, review the fix and apply it. If you are installing Patcherly after the crash and can't open wp-admin, use the recovery mode link WordPress emails to the site admin, then install and connect the plugin so the next occurrence is caught.

= Do I have to read the WordPress debug log myself? =

No. Patcherly reads the PHP error log for you, groups repeated errors into one, and shows what broke, where and why.

= Do I need a Patcherly account? =

Yes, but it's free. [Sign up](https://patcherly.com), install the plugin, and connect. You'll get a 30-day full Pro trial immediately.

= What if I don't like a fix? =

No problem. Reject it before it is applied, or roll back with one click afterwards, as long as the backup exists on your server.

= What data leaves my site? =

Only what's needed to diagnose and fix: error details, a code snippet, and basic site metadata. Never your database, media, or user data. A small script on your pages reports JavaScript errors to your own site first; it sets no cookies, never sends visitor IP addresses to Patcherly, and can be turned off in Settings. Backups stay on your server. You can check exactly what gets sent from the Settings page -> Context. [Privacy Policy](https://patcherly.com/legal/privacy-policy).

= Is anything sent before I connect? =

No. Nothing happens until you complete **Connect with Patcherly** in the plugin.

= Does this replace my dashboard? =

No. wp-admin shows errors and recent activity. Full history, multiple sites, team access, and billing live in the [dashboard](https://app.patcherly.com).

= Can I turn on auto-apply? =

Yes, optional. Most keep manual approval on. Enable auto-apply in your dashboard if you want Patcherly to apply fixes automatically if the fix confidence is above 90% (available on paid plans).

= What is Emergency Rescue? =

A safety net that stays active even if the main plugin can't load (e.g. a bad theme custom code or some plugin update crashed your site completely). Keeps monitoring, patching and rollback available when you need them most. No other tool or plugin provides this feature, keep it on to make sure that no matter how bad a bug is, you can always fix it. On by default; disable in Settings → Advanced if you prefer.

= Does the plugin edit my wp-config.php? =

Only if your website is not already configured to log errors and only with your consent. Pairing alone never changes wp-config. After you connect, **Get started** can apply the debug snippet if the site has no logging yet and you leave that checkbox on. If logging is already configured, Get started skips the snippet. Later you can paste it manually or use **Apply snippet now** in Settings → Advanced.

= Does it work on WordPress Multisite? =

Yes. A super admin network-activates Patcherly once and manages it from the main site. One connection covers every site in the network, and subsite admins cannot change it.

== Changelog ==

= 2.15.2 =
* WordPress Multisite: Patcherly is network-activated once and managed by super admins from the main site. One connection covers every site in the network.
* Subsite admins no longer see or control Patcherly.
* Emergency Rescue also catches crashes on subsites.

= 2.14.11 =
* Error reports that cannot be delivered are kept for three days instead of five tries.
* Patches keep the line endings of your files and no longer add an empty line at the end.
* Passwords and keys inside comments, arrays and JSON are hidden before code is sent for analysis.
* When a fix touches a hidden password or key, Approve now says it was not applied yet and lets you confirm with a second click.

= 2.14.6 =
* Usage on Home only shows a reset date when your plan has one (Personal complimentary fix has no monthly reset).

= 2.14.5 =
* Home only shows the wp-config logging tip when logging is actually missing or unreadable, with a link to the WordPress connector help.
* Unrelated WordPress admin notices on Home move above the Patcherly header instead of landing inside Monitoring live.

= 2.14.3 =
* After you connect, the plugin reads the last 30 days of your logs once and sends a short summary for the dashboard's first-run setup. Nothing from it becomes an error in your list.
* Home shows "What already happened on this site" from that summary: issues, fatal errors, top issues, and the time (and, for WooCommerce stores, the sales) Patcherly would save. It is first-run only and goes away after the first new error (or a week after the scan if the site stays quiet), when the real metrics take over.
* Recent audit shows refused requests as Access Denied.
* Rolled-back errors can no longer be hidden.
* Patches that name a file by its basename resolve through the recent file-content cache.
* Errors: a Legend button opens a panel that explains the status badges and action icons (they no longer sit under the table).
* The fix preview says what happened when there is no fix (analysis failed, rolled back, patch failed, hidden) instead of always asking to analyze.
* When someone clicks Request refresh in the dashboard, the plugin sends fresh site context on its next status check.

= 2.13.0 =
* Overview shows a notice when WordPress reports a plugin update, with a link to the Plugins upgrade list.
* Settings Pause site works when the site is already connected (boolean localize fix).
* Debug wp-config snippet keeps deprecations and notices off-screen and logs PHP fatals only - re-apply the snippet if an older block is still in wp-config.php.
* Sites with a dead OAuth connection no longer spam debug.log about missing Authorization for custom log registration.
* Temporary errors during WordPress core, plugin, or theme updates are skipped locally and not sent to Patcherly.

= 2.11.6 =
* Admin brand header navigates Overview, Errors, and Settings inside the plugin (current page highlighted).

= 2.11.1 =
* Home shows a live monitoring strip and Loading Workspace info while plan details arrive.
* Demo Mode CSS/JS load correctly; Demo row-action icons match the Errors page layout.

= 2.10.5 =
* When a fix cannot apply because the live file changed, the error shows a Stale patch badge; Mark fixed or Delete (no Re-analyze).
* Source changed (analyze) also hides Re-analyze; Mark fixed or Delete only.

= 2.10.4 =
* Rejecting a patch as wrong keeps the error visible with a Bad patch badge so you can re-analyze.
* When the logged code no longer matches the live file, analysis stops early and shows a Source changed badge.

= 2.10.3 =
* Errors can show Awaiting PR merge when a site delivers fixes as a GitHub pull request instead of applying only on the site.

= 2.9.4 =
* Home Dry-run / Test Mode off buttons only appear while that mode is on for the site.
* Recent errors table uses status and severity badges; View all errors link sits under the table like Recent audit.

= 2.9.2 =
* If the site hostname changes (for example after cloning to staging), Patcherly clears local pairing and shows a one-time notice so you can update Sites and Connect again (the original dashboard site is not revoked automatically).

= 2.9.0 =
* Deactivate and uninstall remove the optional wp-config rescue logging snippet and root uploads-hardening block when present.
* Home shows the latest 3 errors above the latest 3 audit events.

= 2.8.0 =
* Re-Connect Account on Home clears the old connection and starts pairing in one click.
* Home pairing and status no longer depend on the Settings script loading.

= 2.7.2 =
* When Dry-run is on for this site, Home and Errors show a clear notice; turn Dry-run off from the Home status bar (turn it on only from Sites in your Patcherly dashboard).
* The same status bar can turn Test Mode off when the dashboard test window is open.
* Connector Status shows Dry-run as Enabled only while it is on.
* Home Overview adds Bugs Pending for open errors on this site.
* Diagnostics no longer includes Send Sample Error - open Test Mode on Sites in your dashboard to send test events safely.

= 2.6.6 =
* Custom error log “found / added” notice shows once per path set: Home no longer repeats it on every visit for the same log.
* Admin top bar pending-error badge uses a red circle with a clear white numeral; Errors submenu matches; shield sits closer to the Patcherly label; submenu sits flush under the bar.
* When Cloudflare blocks automatic apply, Retry Patch tolerates small indentation differences between the proposed fix and the live file (avoids “context mismatch” on theme templates).

= 2.5.19 =
* Applying a fix after Cloudflare blocked automatic patching no longer fails when an older cached patch is still on disk - the connector refreshes the patch before apply.

= 2.5.18 =
* Admin top bar shield shows a visible Patcherly label and a clearer pending-error badge.
* Errors table actions are grouped into review/apply and cleanup rows; shorter messages when Cloudflare blocks automatic patching.
* You can approve a fix from WordPress even when Auto Apply is off - use the Approve icon on the Errors page.

= 2.5.16 =
* Error detail shows why a path was excluded from monitoring or patching, matching the dashboard.
* While analysis is retrying, clearer hints when an automatic retry is overdue - use **Retry analysis** to run now if you prefer.

= 2.5.15 =
* Patcherly shield in the WordPress admin top bar - quick links to Home, Errors, and Settings, plus dashboard Help and Support. Shows how many errors are still pending. Hide it anytime in Settings → Advanced.
* After a plugin update, old flat storage folders under uploads are cleaned up automatically; your backups and unified storage folder are kept.
* Settings → Advanced shows how much disk space pre-apply file backups use, with an option to delete them all (rollback will no longer be possible for those fixes).
* Optional site root .htaccess hardening blocks public HTTP access to uploads/patcherly when your host allows it.

= 2.5.13 =
* Connector Status shows “up to date” when your installed plugin already matches the latest release (no false “update available”).
* Emergency Rescue status badge is green when Rescue is active; red only when it is off or install failed.
* Approving a fix in the dashboard while analysis is still finishing no longer leaves the site stuck waiting - the connector continues and applies.
* PHP fatal errors with a stack trace are reported as one event (fewer duplicate rows).
* Dashboard-triggered rollbacks are honored even when the main plugin recently checked the logs.

= 2.5.12 =
* Emergency Rescue no longer writes Permission denied warnings into PHP error logs when the must-use file cannot be updated (common on managed hosts such as WP Engine).

= 2.5.11 =
* Home Overview “Errors found” card links to the plugin Errors page.
* Home account bar includes a Settings button next to Connect/Disconnect.

= 2.5.10 =
* Custom log discovery no longer shows a false upgrade prompt on Core and Pro plans; the notice on Home appears below Overview.
* Footer Sign up and pairing prompts link to registration with attribution parameters for analytics.

= 2.5.7 =
* After you connect the site, Get started can install Emergency Rescue and optionally apply the wp-config debug snippet (with your consent). Pairing itself still does not change those files.
* Errors list filters now include a **Show only ignored** toggle (matches the Patcherly dashboard).
* Hiding an error no longer surfaces a confusing HTTP 409 in the browser console when the error was already ignored.
* Stops PHP warnings when checking whether Python or Node is available on hosts that block `exec`.
* After activation, the “Plugin activated.” notice includes a bold link to pair the site from the Patcherly Home screen.
* Debug-log wp-config snippet also turns off on-screen PHP errors (`display_errors`) so admin deprecation notices stay in `debug.log` only - re-apply the snippet if an older block is already present.
* When Emergency Rescue cannot overwrite its must-use file (permissions), Patcherly stops retrying on every page load so PHP error logs are not flooded.
* Tested with WordPress 7.1.

= 2.5.2 =
* Maintenance release aligned with current Patcherly connector package.

= 2.5.0 =
* First public release on WP.org