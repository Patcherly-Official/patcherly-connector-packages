<?php
/**
 * CLI: php connectors/php/tests/extract_file_path_test.php
 *
 * Locks multi-language throw-site extract (deepest useful frame) used by
 * exclude_paths / ingest context. Mirrors server extract_source_location()
 * (non-WP candidate stays throw-identical).
 */

require_once dirname(__DIR__) . '/lib/file_context_reader.php';

$source = file_get_contents(dirname(__DIR__) . '/lib/file_context_reader.php');
if ($source === false) {
    fwrite(STDERR, "Cannot read file_context_reader.php\n");
    exit(1);
}
foreach (['patcherly_shared_extract_source_location', 'thrown\s+in', '#(\d+)'] as $needle) {
    if (strpos($source, $needle) === false) {
        fwrite(STDERR, "FAIL: file_context_reader.php missing token '{$needle}'\n");
        exit(1);
    }
}

$cases = [
    ['PHP Fatal error: boom in /var/www/app.php:10', '/var/www/app.php'],
    ['PHP Warning: x in /var/www/f.php on line 42', '/var/www/f.php'],
    ['#0 /var/www/lib/db.php(88): Db->query()', '/var/www/lib/db.php'],
    [
        "#0 /var/www/lib/db.php(88): Db->query()\n#1 /var/www/index.php(10): App->run()",
        '/var/www/lib/db.php',
    ],
    [
        "2026-08-01T20:52:52+00:00 ERROR Error: Call to undefined method CheckoutPricing::multiply_lne() "
        . "[checkout] in /app/Logic.php:5\n"
        . "#0 /app/server.php(63): CheckoutPricing->line_total(1999, 2)\n"
        . "#1 /app/server.php(102): run_work(Object(CheckoutPricing), 1)\n"
        . "#2 {main}",
        '/app/Logic.php',
    ],
    [
        "Traceback (most recent call last):\n"
        . "  File \"/app/server.py\", line 120, in _run_work\n"
        . "  File \"/app/shipping.py\", line 8, in validate_shipping_zone\n",
        '/app/shipping.py',
    ],
    ['File "/app/x.py", line 1', '/app/x.py'],
    ['at Object.<anonymous> (/srv/app/index.js:12:34)', '/srv/app/index.js'],
    ['at /srv/app/anon.js:5:1', '/srv/app/anon.js'],
    ['worker@/srv/app/worker.js:88:15', '/srv/app/worker.js'],
    [
        "PHP Fatal error:  Uncaught InvalidArgumentException: bad in /app/vendor/acme/slugger/Slugger.php:9\n"
        . "Stack trace:\n#0 /app/product.php(4): Acme\\Slugger::slug(NULL)\n#1 {main}\n"
        . "  thrown in /app/vendor/acme/slugger/Slugger.php on line 9",
        '/app/product.php',
    ],
    [
        "PHP Fatal error:  Uncaught Error: bad in /app/vendor/acme/pdf/Pdf.php:9\nStack trace:\n#0 {main}\n"
        . "  thrown in /app/vendor/acme/pdf/Pdf.php on line 9",
        '/app/vendor/acme/pdf/Pdf.php',
    ],
    [
        "PHP Fatal error:  Uncaught TypeError: a in /app/lines.php:7\nStack trace:\n#0 {main}\n\n"
        . "Next RuntimeException: b in /app/orders.php:16\nStack trace:\n#0 {main}\n  thrown in /app/orders.php on line 16",
        '/app/orders.php',
    ],
    ['plain log line with no path', null],
];
foreach ($cases as [$in, $want]) {
    $got = patcherly_shared_extract_file_path_from_log($in);
    if ($got !== $want) {
        fwrite(STDERR, "FAIL: extract(" . substr($in, 0, 40) . ") => " . var_export($got, true) . ", want " . var_export($want, true) . "\n");
        exit(1);
    }
}

// The default path rules match at any depth.
putenv('PATCHERLY_AGENT_NOAUTORUN=1');
error_reporting(E_ALL & ~E_DEPRECATED);
require_once dirname(__DIR__) . '/patcherly_agent.php';
$agent = (new ReflectionClass(PHPAgent::class))->newInstanceWithoutConstructor();
$excluded = new ReflectionMethod(PHPAgent::class, 'isPathExcluded');
$excluded->setAccessible(true);
foreach (['/srv/shop/api/vendor/acme/pdf/Pdf.php' => true, '/srv/shop/api/lib/Pdf.php' => false] as $path => $want) {
    if ($excluded->invoke($agent, $path) !== $want) {
        fwrite(STDERR, "FAIL: isPathExcluded({$path})\n");
        exit(1);
    }
}

echo "extract_file_path_test.php: OK\n";
