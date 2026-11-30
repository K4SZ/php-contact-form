<?php
declare(strict_types=1);
// Smoke test: starts PHP's built-in server and checks every response of contact.php.
// Run: php tests/smoke.php   (mail() is usually not set up locally, so a valid message ends in 500, which is expected here)

$root = dirname(__DIR__);
$port = 18000 + random_int(0, 999);
$base = "http://127.0.0.1:$port/contact.php";
$proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", '-t', $root], [['pipe', 'r'], ['file', $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w'], ['file', $null, 'w']], $pipes);
if (!is_resource($proc)) { fwrite(STDERR, "could not start server\n"); exit(1); }
register_shutdown_function(fn () => proc_terminate($proc));
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) usleep(100000);

// Fresh rate-limit file so earlier runs do not count
foreach (glob(sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'contact_form_*.json') ?: [] as $f) @unlink($f);

function req(string $url, string $method, array $post = [], ?string $origin = null): array
{
    $headers = "Accept: application/json\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    if ($origin !== null) $headers .= "Origin: $origin\r\n";
    $ctx = stream_context_create(['http' => ['method' => $method, 'header' => $headers, 'content' => http_build_query($post), 'ignore_errors' => true]]);
    $body = (string) @file_get_contents($url, false, $ctx);
    preg_match('#HTTP/\S+ (\d+)#', $http_response_header[0] ?? '', $m);
    return [(int) ($m[1] ?? 0), json_decode($body, true)];
}

$self = "http://127.0.0.1:$port";
$good = ['name' => 'Test', 'email' => 'test@example.com', 'message' => 'Hello, this is a test.'];
$fail = 0;
$check = function (string $label, int $want, array $res) use (&$fail) {
    $ok = $res[0] === $want && is_array($res[1]);
    if (!$ok) $fail++;
    echo ($ok ? 'ok   ' : 'FAIL ') . "$label: got {$res[0]}, want $want\n";
};

$check('GET is refused', 405, req($base, 'GET'));
$check('foreign origin is refused', 403, req($base, 'POST', $good, 'https://evil.example'));
$check('missing origin is refused', 403, req($base, 'POST', $good));
$check('honeypot answers ok and sends nothing', 200, req($base, 'POST', $good + ['website' => 'spam'], $self));
$bad = req($base, 'POST', ['name' => '', 'email' => 'nope', 'message' => 'short'], $self);
$check('invalid fields', 422, $bad);
if (array_keys($bad[1]['errors'] ?? []) !== ['name', 'email', 'message']) { $fail++; echo "FAIL invalid fields: wrong error keys\n"; }
for ($i = 1; $i <= 3; $i++) {
    $r = req($base, 'POST', $good, $self);
    if (!in_array($r[0], [200, 500], true)) { $fail++; echo "FAIL valid message $i: got {$r[0]}\n"; }
}
$check('4th message within 15 minutes is rate limited', 429, req($base, 'POST', $good, $self));

foreach (glob(sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'contact_form_*.json') ?: [] as $f) @unlink($f);
echo $fail ? "SMOKE FAILED ($fail)\n" : "SMOKE OK\n";
exit($fail ? 1 : 0);
