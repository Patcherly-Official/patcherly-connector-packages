<?php
declare(strict_types=1);
/**
 * Browser JavaScript errors on a PHP site: page script, reports, limits, and the way through the PHP log.
 *
 * Run: php connectors/php/tests/browser_errors_test.php
 */

$connector = dirname(__DIR__);
$root = str_replace('\\', '/', (string) realpath(sys_get_temp_dir())) . '/patcherly_php_browser_errors_' . getmypid();
$site = $root . '/public';
$temp = $root . '/tmp';
mkdir($site . '/js', 0777, true);
mkdir($temp, 0777, true);
$started = time();
$_SERVER['DOCUMENT_ROOT'] = $site;
require_once $connector . '/browser_errors.php';

$failures = 0;
function check(string $label, bool $ok): void {
    global $failures;
    if (!$ok) {
        $failures++;
        fwrite(STDERR, "FAIL: {$label}\n");
    }
}

file_put_contents($site . '/js/cart.js', "function total(cart) {\n  return cart.items.length;\n}\ntotal();\n");
file_put_contents($site . '/js/bundle.js', str_repeat('var a=1;', 400) . "\n");
file_put_contents($site . '/js/cart.min.js', "function t(c){return c.items}\n");
file_put_contents($site . '/secret.php', "<?php // secret\n");
file_put_contents($root . '/outside.js', "boom();\n");
$cart = $site . '/js/cart.js';
$js = 'https://shop.test/js/cart.js';
/** What the page script sends: a checksum of each script, by its address in the stack. */
$checksums = static function (string $stack) use ($site): string {
    $files = [];
    preg_match_all('~https?://[^\s()]+?(?=:\d+:\d+)~', $stack, $m);
    foreach ($m[0] as $url) {
        $file = $site . rawurldecode((string) parse_url($url, PHP_URL_PATH));
        if (is_file($file)) { $files[$url] = hash_file('crc32b', $file); }
    }
    return (string) json_encode($files);
};
$report = static function (array $over) use ($js, $site, $checksums): ?array {
    $report = $over + [
        'name' => 'TypeError', 'message' => "Cannot read properties of undefined (reading 'items')",
        'stack' => '', 'url' => $js, 'line' => '2', 'column' => '15',
    ];
    $stack = is_string($report['url']) ? $report['stack'] . "\n" . $report['url'] . ':1:1' : '';
    return PatcherlyBrowserErrors::toLogLine($report + ['files' => $checksums($stack)], $site, 'shop.test');
};

$stacks = [
    'chrome'  => "TypeError: x\n    at total ({$js}?ver=1.2:2:15)\n    at {$js}?ver=1.2:4:1",
    'firefox' => "total@{$js}?ver=1.2:2:10\n@{$js}?ver=1.2:4:1\n",
    'safari'  => "total@{$js}:2:14\nglobal code@{$js}:4:6",
];
foreach ($stacks as $browser => $stack) {
    $got = $report(['stack' => $stack]);
    check("{$browser} stack maps to the file on disk", $got !== null && $got['file'] === $cart && $got['line'] === 2);
}
$line = (string) $report(['stack' => $stacks['chrome']])['log_line'];
check('log line reads like the console', strpos($line, "Uncaught TypeError: Cannot read properties of undefined (reading 'items')\n    at total ({$cart}:2:15)") === 0);

$dropped = [
    'another domain'    => ['url' => 'https://evil.test/js/cart.js'],
    'missing file'      => ['url' => 'https://shop.test/js/none.js'],
    'line past the end' => ['line' => '900'],
    'column past end'   => ['column' => '900'],
    'compressed file'   => ['url' => 'https://shop.test/js/bundle.js', 'line' => '1', 'column' => '5'],
    'min.js'            => ['url' => 'https://shop.test/js/cart.min.js', 'line' => '1', 'column' => '5'],
    'PHP file'          => ['url' => 'https://shop.test/secret.php', 'line' => '1', 'column' => '1'],
    'folder escape'     => ['url' => 'https://shop.test/%2e%2e/outside.js', 'line' => '1', 'column' => '1'],
    'path in message'   => ['message' => 'boom in /var/www/html/config.php:1'],
    'array for text'    => ['url' => ['x'], 'stack' => ['y']],
];
foreach ($dropped as $label => $over) {
    check("dropped: {$label}", $report($over) === null);
}

// Only the copy that is on disk counts, and a script that did not load is named.
file_put_contents($site . '/js/coupon.js', "function apply(code) {\n  return code.trim();\n}\n");
$couponUrl = 'https://shop.test/js/coupon.js';
$two = "TypeError: x\n    at apply ({$couponUrl}:2:15)\n    at total ({$js}:2:3)";
$sum = hash_file('crc32b', $cart);
check('both files of a stack are named', strpos((string) ($report(['stack' => $two])['log_line'] ?? ''), "coupon.js:2:15)\n    at total ({$cart}:2:3)") !== false);
check('an old copy is dropped, also when the position fits another file of the stack',
    $report(['stack' => $two, 'files' => json_encode([$couponUrl => '00000000', $js => $sum])]) === null);
check('no checksum: dropped', $report(['stack' => $two, 'files' => '']) === null);
$missing = ['name' => 'ReferenceError', 'message' => 'jQuery is not defined'];
$got = $report($missing + ['failed' => 'https://cdn.test/npm/jquery@3.7.1/jquery.min.js?x=1']);
check('the script that did not load is named under the message', $got !== null && $got['key'] === 'missing:jQuery' && strpos($got['log_line'],
    "Uncaught ReferenceError: jQuery is not defined\nMissing on this page: jQuery. Scripts that did not load: cdn.test/npm/jquery@3.7.1/jquery.min.js\n    at ") === 0);
check('own script that is on disk: a visitor\'s connection, dropped', $report($missing + ['failed' => 'https://shop.test/js/cart.min.js']) === null);

// The address of a reported script carries the file time.
$time = filemtime($cart);
$followed = [$cart => 1];
$addresses = [
    '<script src="/js/cart.js"></script>'                => "<script src=\"/js/cart.js?patcherly={$time}\"></script>",
    "<script defer SRC='../js/cart.js?v=2&amp;b=1'>"     => "<script defer SRC='../js/cart.js?v=2&amp;b=1&amp;patcherly={$time}'>",
    '<script src="https://shop.test/js/cart.js#x">'      => "<script src=\"https://shop.test/js/cart.js?patcherly={$time}#x\">",
    '<script src="//shop.test/js/cart.js">'              => "<script src=\"//shop.test/js/cart.js?patcherly={$time}\">",
    '<script src="https://cdn.test/js/cart.js">'         => null,
    '<script src="/js/coupon.js">'                       => null,
    '<script src="cart.js">'                             => null,
    '<script>var a = "<img src=\'/js/cart.js\'>";</script>' => null,
    '<img src="/js/cart.js">'                            => null,
];
foreach ($addresses as $html => $expected) {
    check("address: {$html}", PatcherlyBrowserErrors::addFileTimes($html, $followed, $site, 'shop.test', '/shop/cart') === ($expected ?? $html));
}

// Through the PHP log.
check('log line survives the trip', PatcherlyBrowserErrors::decode('[26-Dec-2026 10:00:00 UTC] ' . PatcherlyBrowserErrors::encode($line, 1790000000) . ', referer: https://shop.test/') === [$line, 1790000000]);
$long = "Uncaught Error: x\n    at a ({$cart}:2:1)\n";
for ($i = 0; $i < 14; $i++) { $long .= '    at ' . bin2hex(random_bytes(40)) . " ({$cart}:2:1)\n"; }
$encoded = PatcherlyBrowserErrors::encode(rtrim($long), time());
check('long stacks are shortened to fit one log line', strlen($encoded) <= 900
    && strpos((string) (PatcherlyBrowserErrors::decode($encoded)[0] ?? ''), "Uncaught Error: x\n    at a ({$cart}:2:1)") === 0);
check('other log lines are left alone', PatcherlyBrowserErrors::decode('PHP Fatal error: x in /a.php:1') === null
    && PatcherlyBrowserErrors::decode(PatcherlyBrowserErrors::LOG_MARKER . ' 1790000000 bm90IHppcHBlZA==') === null);

// Token and limits.
$today = intdiv(time(), 86400);
check('token of today', PatcherlyBrowserErrors::tokenValid(PatcherlyBrowserErrors::token()));
check('token too old', !PatcherlyBrowserErrors::tokenValid(PatcherlyBrowserErrors::token($today - 8)));
check('token from the future', !PatcherlyBrowserErrors::tokenValid(PatcherlyBrowserErrors::token($today + 1)));
check('made-up token', !PatcherlyBrowserErrors::tokenValid($today . '.' . str_repeat('a', 64)));
check('first report counts', PatcherlyBrowserErrors::withinLimits('a.js:1', '1.1.1.1'));
check('same place again is dropped', !PatcherlyBrowserErrors::withinLimits('a.js:1', '2.2.2.2'));
$accepted = 1;
for ($i = 2; $i <= 50; $i++) { $accepted += (int) PatcherlyBrowserErrors::withinLimits("a.js:{$i}", '1.1.1.1'); }
check('one visitor is capped', $accepted === 10);
for ($i = 1; $i <= 200; $i++) { $accepted += (int) PatcherlyBrowserErrors::withinLimits("b.js:{$i}", "10.0.0.{$i}"); }
check('the site is capped', $accepted === 30);
$stateFiles = array_values(array_filter(
    (array) glob(sys_get_temp_dir() . '/patcherly-browser-errors-*.json'),
    static function (string $file) use ($started): bool { return (int) filemtime($file) >= $started; }
));
check('one private state file without visitor addresses', count($stateFiles) === 1
    && (DIRECTORY_SEPARATOR === '\\' || (fileperms($stateFiles[0]) & 0777) === 0600)
    && strpos((string) file_get_contents($stateFiles[0]), '1.1.1.1') === false);

// A signature can start like an exponent, "20813.5e1...": still a valid token.
do {
    unlink($stateFiles[0]);
} while (!preg_match('/\.\d+e\d/', PatcherlyBrowserErrors::token()));
check('token that looks like a number', PatcherlyBrowserErrors::tokenValid(PatcherlyBrowserErrors::token()));

// A real site: PHP's web server with the documented auto_prepend_file line.
file_put_contents($site . '/index.php', "<?php ?><!doctype html><html><head lang=\"en\"><title>\$1</title></head><body><header>x</header><?php flush(); ?><script src=\"/js/cart.js\"></script></body></html>");
file_put_contents($site . '/api.php', "<?php header('Content-Type: application/json'); echo '{\"html\":\"<head>\"}';");
file_put_contents($site . '/length.php', "<?php header('Content-Length: 13'); echo '<head></head>';");
$socket = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr(strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
fclose($socket);
$log = $root . '/php.log';
$server = proc_open(
    [PHP_BINARY, '-d', "auto_prepend_file={$connector}/browser_errors.php", '-d', 'log_errors=1', '-d', "error_log={$log}",
        '-d', "sys_temp_dir={$temp}", '-S', "127.0.0.1:{$port}", '-t', $site],
    [['pipe', 'r'], ['file', $root . '/server.log', 'w'], ['file', $root . '/server.log', 'a']],
    $pipes
);
$base = "http://127.0.0.1:{$port}";
$get = static function (string $path, ?array $post = null) use ($base, &$status): string {
    $http = ['ignore_errors' => true, 'timeout' => 5];
    if ($post !== null) {
        $http += ['method' => 'POST', 'content' => http_build_query($post), 'header' => 'Content-Type: application/x-www-form-urlencoded'];
    }
    $body = @file_get_contents($base . $path, false, stream_context_create(['http' => $http]));
    $status = (int) substr($http_response_header[0] ?? '', 9, 3);
    return (string) $body;
};
for ($i = 0; $i < 50 && $get('/index.php') === ''; $i++) { usleep(100000); }

$page = $get('/index.php?a=1');
check('script is the first thing in head', strpos($page, '<head lang="en"><script src="/index.php?patcherly_browser_errors=js"></script><title>$1</title>') !== false
    && substr_count($page, 'patcherly_browser_errors') === 1);
check('JSON is left alone', $get('/api.php') === '{"html":"<head>"}');
check('a page with a fixed length is left alone', $get('/length.php') === '<head></head>');
$script = $get('/index.php?patcherly_browser_errors=js');
check('script carries its settings', preg_match('/^window\.PATCHERLY_BROWSER_ERRORS=(\{.*\});$/m', $script, $m) === 1 && strpos($script, 'sendBeacon') !== false);
$config = json_decode($m[1] ?? '{}', true);
$stack = "TypeError: boom\n    at total ({$base}/js/cart.js:2:15)";
$post = ['token' => $config['token'] ?? '', 'name' => 'TypeError', 'message' => 'boom', 'stack' => $stack, 'files' => $checksums($stack)];
check('no reported script: addresses are unchanged', strpos($page, 'src="/js/cart.js"') !== false);
$get($config['url'] ?? '/', ['token' => 'x'] + $post);
check('a forged report gets the same answer and no log line', $status === 204 && strpos((string) @file_get_contents($log), PatcherlyBrowserErrors::LOG_MARKER) === false);
$get($config['url'] ?? '/', $post);
check('a real report reaches the PHP log', $status === 204
    && (PatcherlyBrowserErrors::decode((string) @file_get_contents($log))[0] ?? '') === "Uncaught TypeError: boom\n    at total ({$cart}:2:15)");
$get($config['url'] ?? '/', $post);
check('and is logged once', substr_count((string) @file_get_contents($log), PatcherlyBrowserErrors::LOG_MARKER) === 1);
touch($cart, $time - 500);
check('from then on its address follows the file, also in a page sent in parts', strpos($get('/index.php'), 'src="/js/cart.js?patcherly=' . ($time - 500) . '"') !== false);
array_map('unlink', $stateFiles);
proc_terminate($server);
proc_close($server);

// The agent reads that log line and sends it like any other error, as JavaScript from a browser.
putenv('PATCHERLY_AGENT_NOAUTORUN=1');
putenv('PATCHERLY_TARGET_ROOTS=' . $site);
require_once $connector . '/patcherly_agent.php';
class BrowserProbeAgent extends PHPAgent {
    public $seen = [];
    public function __construct() {}
    public function processError($errorContext, string $source = 'log_monitor', ?int $occurredAt = null) { $this->seen[] = [$source, $errorContext, abs(time() - $occurredAt) < 120]; }
}
$agent = new BrowserProbeAgent();
$poll = new ReflectionMethod(PHPAgent::class, 'pollOneLogPath');
$poll->setAccessible(true);
$logged = (string) file_get_contents($log);
file_put_contents($log, '');
$poll->invoke($agent, $log);
file_put_contents($log, $logged);
clearstatcache();
$poll->invoke($agent, $log);
check('the agent takes it from the log', $agent->seen === [['browser', "Uncaught TypeError: boom\n    at total ({$cart}:2:15)", true]]);
$related = patcherly_shared_enrich_ingest_payload_with_file_context([], (string) $report(['stack' => $two])['log_line'], 'browser')['ingest_file_context'] ?? [];
check('the other script of the stack is sent too', substr($related['file_path'] ?? '', -9) === 'coupon.js'
    && array_column($related['related'] ?? [], 'file_path') === [$cart]);

// A missing name: the PHP code that loads the scripts goes with it.
mkdir($site . '/inc');
file_put_contents($site . '/inc/footer.php', "<?php if (\$page === 'x'): ?>\n<script src=\"/js/basket.js\"></script>\n<?php endif; ?>\n<script src=\"/js/cart.js\"></script>\n");
$missing = $report(['name' => 'ReferenceError', 'message' => 'Basket is not defined', 'stack' => "x\n    at total ({$js}:2:3)"]);
$related = patcherly_shared_enrich_ingest_payload_with_file_context([], (string) $missing['log_line'], 'browser')['ingest_file_context']['related'] ?? [];
check('the PHP code that loads the script is sent', ($related[0]['file_path'] ?? '') === $site . '/inc/footer.php'
    && $related[0]['line_number'] === 2);

// The copies shared with the WordPress connector stay the same.
$wp = dirname($connector) . '/patcherly';
if (is_dir($wp)) {
    $code = static function (string $file): string {
        return (string) strstr(str_replace("\r", '', (string) file_get_contents($file)), '(function');
    };
    check('page script is the WordPress one', $code($connector . '/lib/browser_errors.js') === $code((string) current((array) glob($wp . '/assets/js/*browser-errors*.js'))));
    $loaders = static function (string $file): string {
        return str_replace(["\r", "if (!defined('ABSPATH')) {\n    exit;\n}\n\n"], '', (string) file_get_contents($file));
    };
    check('search for the loading code is the WordPress one',
        $loaders($connector . '/lib/script_loaders.php') === $loaders($wp . '/includes/context/script_loaders.php'));
    $list = static function (string $dir): array {
        $out = [];
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $f) {
            $out[substr($f->getPathname(), strlen($dir))] = md5(str_replace("\r", '', (string) file_get_contents($f->getPathname())));
        }
        ksort($out);
        return $out;
    };
    check('JavaScript parser is the WordPress one', $list($connector . '/third-party/peast') === $list($wp . '/includes/third-party/peast'));
}

$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname()); }
rmdir($root);

if ($failures > 0) { exit(1); }
echo "browser_errors_test.php: OK\n";
