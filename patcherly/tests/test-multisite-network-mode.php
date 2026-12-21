<?php
// Direct-access protection (WordPress.org Plugin Check requirement).
// Allow CLI invocation for the test runner; deny everything else.
if (!defined('ABSPATH') && PHP_SAPI !== 'cli') { exit; }
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals,WordPress.WP.AlternativeFunctions,WordPress.Security.EscapeOutput -- dev-only test scaffolding; excluded from production distribution via .distignore.

/**
 * Multisite network mode: one Patcherly per network, run from the main site, super admins only.
 */

function ms_fail($msg) { fwrite(STDERR, "FAIL: {$msg}\n"); exit(1); }

$root = dirname(__DIR__);
$main = file_get_contents($root . '/patcherly.php');
$rescue = file_get_contents($root . '/rescue/patcherly-rescue.php');
$ctx = file_get_contents($root . '/includes/context/context_collector.php');
if ($main === false || $rescue === false || $ctx === false) {
    ms_fail('Could not read plugin sources.');
}

/* 1. Network-only activation. */
if (!preg_match('/^\s*\*\s*Network:\s*true\s*$/m', substr($main, 0, 2048))) {
    ms_fail('patcherly.php header must declare "Network: true" (network activation only on multisite).');
}

/* 2. Super-admin capability on multisite, everywhere. */
if (!preg_match("/function patcherly_admin_capability\(\): string \{\s*return is_multisite\(\) \? 'manage_network_options' : 'manage_options';/", $main)) {
    ms_fail('patcherly_admin_capability() must return manage_network_options on multisite and manage_options otherwise.');
}
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
foreach ($it as $file) {
    $path = str_replace('\\', '/', $file->getPathname());
    if (substr($path, -4) !== '.php' || strpos($path, '/tests/') !== false) {
        continue;
    }
    $src = file_get_contents($path);
    if (preg_match("/current_user_can\s*\(\s*['\"]manage_options['\"]/", $src)
        || preg_match("/add_(sub)?menu_page\([^;]*'manage_options'/s", $src)) {
        ms_fail("{$path} must gate admin access with patcherly_admin_capability(), not a literal manage_options.");
    }
}

/* 3. Subsites load nothing: the early return precedes every include and the plugin boot. */
$guard = strpos($main, "if (is_multisite() && !is_main_site()) {\n    return;\n}");
if ($guard === false) {
    $guard = strpos($main, "if (is_multisite() && !is_main_site()) {\r\n    return;\r\n}");
}
$first_require = strpos($main, "require_once __DIR__ . '/includes/api_paths.php';");
$boot = strpos($main, 'new Patcherly_Connector_Plugin();');
if ($guard === false || $first_require === false || $boot === false || $guard > $first_require || $guard > $boot) {
    ms_fail('patcherly.php must return on network subsites before loading includes or booting the plugin.');
}
if (strpos($main, '$wpdb->sitemeta') !== false || preg_match('/(get|update|add)_site_option\(/', $main)) {
    ms_fail('patcherly.php keeps all state in the main site options table; it must not read/write network (site) options.');
}

/* 4. Rescue runs every entry point in the main site's context. */
foreach ([
    "patcherly_rescue_on_main_site([Patcherly_Rescue_Bootstrap::class, 'boot']);",
    "patcherly_rescue_on_main_site([self::class, 'on_shutdown']);",
    "patcherly_rescue_on_main_site([self::class, 'maybe_heavy_poll']);",
    "return patcherly_rescue_resolve_main_file('includes/api_paths.php');",
] as $needle) {
    if (strpos($rescue, $needle) === false) {
        ms_fail("rescue/patcherly-rescue.php must contain: {$needle}");
    }
}
if (preg_match("/register_shutdown_function\(\[self::class/", $rescue) || preg_match("/add_action\('shutdown', \[self::class/", $rescue)) {
    ms_fail('Rescue shutdown hooks must go through patcherly_rescue_on_main_site().');
}

// Behaviour: extract patcherly_rescue_on_main_site() and run it against multisite stubs.
$start = strpos($rescue, 'function patcherly_rescue_on_main_site(');
$open = strpos($rescue, '{', $start);
$depth = 0;
for ($i = $open; $i < strlen($rescue); $i++) {
    if ($rescue[$i] === '{') { $depth++; }
    elseif ($rescue[$i] === '}') { $depth--; if ($depth === 0) { break; } }
}
$GLOBALS['ms_multisite'] = true;
$GLOBALS['ms_blog'] = 3;
$GLOBALS['ms_stack'] = [];
function is_multisite() { return $GLOBALS['ms_multisite']; }
function get_main_site_id() { return 1; }
function is_main_site() { return $GLOBALS['ms_blog'] === 1; }
function switch_to_blog($id) { $GLOBALS['ms_stack'][] = $GLOBALS['ms_blog']; $GLOBALS['ms_blog'] = $id; }
function restore_current_blog() { $GLOBALS['ms_blog'] = array_pop($GLOBALS['ms_stack']); }
eval(substr($rescue, $start, $i - $start + 1));

$seen = patcherly_rescue_on_main_site(static function () { return $GLOBALS['ms_blog']; });
if ($seen !== 1 || $GLOBALS['ms_blog'] !== 3) {
    ms_fail('On a subsite, Rescue work must run as the main site and restore the subsite afterwards.');
}
try {
    patcherly_rescue_on_main_site(static function () { throw new RuntimeException('boom'); });
} catch (RuntimeException $e) {
    // expected
}
if ($GLOBALS['ms_blog'] !== 3) {
    ms_fail('Rescue must restore the subsite even when the work throws.');
}
$GLOBALS['ms_blog'] = 1;
patcherly_rescue_on_main_site(static function () {});
$GLOBALS['ms_multisite'] = false;
$GLOBALS['ms_blog'] = 7;
patcherly_rescue_on_main_site(static function () {});
if ($GLOBALS['ms_stack'] !== [] || $GLOBALS['ms_blog'] !== 7) {
    ms_fail('Rescue must not switch sites on the main site or on single-site installs.');
}

/* 5. Site context lists network-activated plugins. */
if (strpos($ctx, "get_site_option('active_sitewide_plugins'") === false) {
    ms_fail('Context collector must include network-activated plugins (active_sitewide_plugins) on multisite.');
}

echo "OK: multisite network mode\n";
