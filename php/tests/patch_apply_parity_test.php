<?php
/**
 * Patch applicator parity - multi-site mid-hunk context + decorative trailing.
 */
declare(strict_types=1);

require_once dirname(__DIR__) . '/patch_applicator.php';

$failed = 0;
function fail(string $msg): void {
    global $failed;
    $failed++;
    fwrite(STDERR, "FAIL: {$msg}\n");
}

$tmp = sys_get_temp_dir() . '/patcherly-php-patch-' . bin2hex(random_bytes(4));
mkdir($tmp, 0777, true);
putenv('PATCHERLY_TARGET_ROOTS=' . $tmp);

$applicator = new PatchApplicator();

$multiPath = $tmp . '/logic.php';
file_put_contents($multiPath, "line1\nold_a\nmid\nold_b\ntail\n");
$multiPatch = <<<'PATCH'
--- a/logic.php
+++ b/logic.php
@@ -1,5 +1,5 @@
 line1
-old_a
+new_a
 mid
-old_b
+new_b
 tail
PATCH;
$fps = $applicator->parsePatch($multiPatch);
$result = $applicator->applyPatch($fps[0], $multiPath, false, false);
if (empty($result['success'])) {
    fail('multi-site single hunk must apply: ' . ($result['message'] ?? ''));
} else {
    $got = str_replace("\r\n", "\n", (string) file_get_contents($multiPath));
    if (!preg_match('/^line1\nnew_a\nmid\nnew_b\ntail\n/', $got)) {
        fail('multi-site apply output mismatch: ' . json_encode($got));
    }
}

$donePath = $tmp . '/logic_done.php';
file_put_contents($donePath, "line1\nnew_a\nmid\nnew_b\ntail\n");
$fpsDone = $applicator->parsePatch(str_replace('logic.php', 'logic_done.php', $multiPatch));
$resultDone = $applicator->applyPatch($fpsDone[0], $donePath, false, false);
if (empty($resultDone['success'])) {
    fail('already-applied multi-site hunk must succeed: ' . ($resultDone['message'] ?? ''));
}

// Decorative trailing on truncated file (single-site unchanged).
$truncPath = $tmp . '/trunc.php';
file_put_contents($truncPath, "<?php\nfoo\n");
$truncPatch = <<<'PATCH'
--- a/trunc.php
+++ b/trunc.php
@@ -1,2 +1,2 @@
 <?php
-foo
+bar
 ?>
</div>
PATCH;
$fpsT = $applicator->parsePatch($truncPatch);
$resultT = $applicator->applyPatch($fpsT[0], $truncPath, false, false);
if (empty($resultT['success'])) {
    fail('decorative trailing on truncated file must apply: ' . ($resultT['message'] ?? ''));
}

// A write the site refuses is a failure, never "applied". Root can write anything, so it can't test this.
$lockedPath = $tmp . '/locked.php';
file_put_contents($lockedPath, "line1\nold_a\nmid\nold_b\ntail\n");
chmod($lockedPath, 0444);
clearstatcache();
if (!is_writable($lockedPath)) {
    $fpsLocked = $applicator->parsePatch(str_replace('logic.php', 'locked.php', $multiPatch));
    foreach ([true, false] as $dryRun) {
        $resultLocked = $applicator->applyPatch($fpsLocked[0], $lockedPath, $dryRun, true);
        if (!empty($resultLocked['success']) || ($resultLocked['reason'] ?? '') !== 'file_not_writable') {
            fail('read-only file must fail with file_not_writable: ' . json_encode($resultLocked));
        }
    }
}

// Syntax check: broken code is refused and the file is never written.
$syntaxCase = static function (string $name, string $code, int $line, string $new) use ($applicator, $tmp): array {
    $path = $tmp . '/' . $name;
    file_put_contents($path, $code);
    touch($path, 1000000000);
    $old = explode("\n", $code)[$line - 1];
    $patches = $applicator->parsePatch("--- a/{$name}\n+++ b/{$name}\n@@ -{$line},1 +{$line},1 @@\n-{$old}\n+{$new}\n");
    $result = $applicator->applyPatch($patches[0], $path);
    clearstatcache();
    return [$result, file_get_contents($path) === $code && filemtime($path) === 1000000000];
};
$js = "jQuery(function ($) {\n  var total = cart.items.length;\n  \$('#total').text(total);\n});\n";
$module = "import { a } from './a.js';\nexport const b = a.items.length;\n";
$lines = "const x = 1;\n";
foreach ([
    ['good.js', $js, 2, '  const total = cart?.items?.length ?? 0;', true],
    ['module.js', $module, 2, 'export const b = a?.items?.length ?? 0;', true],
    ['module.mjs', $module, 2, 'export const b = a.items.length);', false],
    ['bracket.js', $js, 2, '  var total = (cart.items || [].length;', false],
    ['brace.js', $js, 2, '  if (cart) { var total = 1;', false],
    ['quote.js', $js, 3, "  \$('#total).text(total);", false],
    ['parser-gap.js', $js . "<div>{x}</div>;\n", 2, '  var total = (1;', true], // not readable before the patch either
    ['style.css', "a { color: red; }\n", 1, 'a { color: ', true],
    ['too-big.js', $lines . str_repeat("// filler\n", 60000), 1, 'const x = (1;', true],
    ['bad.php', "<?php\n\$a = 1;\n", 2, '$a = (1;', false],
] as [$name, $code, $line, $new, $accepted]) {
    [$result, $untouched] = $syntaxCase($name, $code, $line, $new);
    if ($result['success'] !== $accepted || $untouched === $accepted) {
        fail("syntax check {$name}: " . var_export($result, true));
    }
    if (!$accepted && strpos($name, 'js') !== false && !preg_match('/JavaScript syntax error on line \d+: /', $result['message'])) {
        fail("syntax check {$name} must name the line: {$result['message']}");
    }
}

if ($failed > 0) {
    fwrite(STDERR, "php patch_apply_parity_test.php: {$failed} failed\n");
    exit(1);
}
echo "php patch_apply_parity_test.php: OK\n";
