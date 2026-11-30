<?php
declare(strict_types=1);
/*
 * Minimal contact form handler for plain PHP hosting (no Composer, no database, no SMTP library).
 * Accepts a POST from the form, sends the message with mail() to $to.
 * Protection: same-origin check, honeypot field, rate limit per hashed IP, length limits.
 * Response: JSON when the request sends "Accept: application/json", otherwise a redirect back to the form.
 */

// ---- Configuration: change these four lines ----
$to       = 'you@example.com';       // where messages go
$from     = 'noreply@example.com';   // sender on your own domain (for SPF); replies go to the visitor via Reply-To
$host     = 'www.example.com';       // your site's host name, used for the origin check and the mail subject
$formPage = 'index.html';            // page to redirect back to when JavaScript is off
$rateMax  = 3;                       // at most 3 messages …
$rateSecs = 15 * 60;                 // … per 15 minutes and IP

$wantsJson = str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json');

function reply(int $code, bool $ok, string $msg, array $errors = []): never
{
    global $wantsJson, $formPage;
    if ($wantsJson) {
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['ok' => $ok, 'message' => $msg, 'errors' => $errors], JSON_UNESCAPED_UNICODE);
    } else {
        header('Location: ' . $formPage . '?' . ($ok ? 'sent=1' : 'error=1'), true, 303);
    }
    exit;
}

function field(string $k, int $max): string
{
    $v = $_POST[$k] ?? '';
    if (!is_string($v)) return '';
    $v = trim(str_replace("\0", '', $v));
    return strlen($v) > $max ? substr($v, 0, $max) : $v;
}

function oneLine(string $s): string { return trim(preg_replace('/[\r\n\t]+/', ' ', $s) ?? ''); }

function mimeWord(string $s): string { return '=?UTF-8?B?' . base64_encode($s) . '?='; }

// Rate limit: one JSON file in the temp folder, key = salted SHA-256 of the IP (the IP itself is never stored).
// shortcut: fails open if the temp file cannot be opened or locked; use a database if you need a hard limit.
function rateAllow(string $key, int $max, int $secs): bool
{
    $file = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'contact_form_' . substr(hash('sha256', __FILE__), 0, 12) . '.json';
    $fh = @fopen($file, 'c+');
    if ($fh === false) return true;
    try {
        if (!flock($fh, LOCK_EX)) return true;
        $data = json_decode((string) stream_get_contents($fh), true);
        $data = is_array($data) ? $data : [];
        $now = time();
        foreach ($data as $k => $t) {
            $t = array_values(array_filter((array) $t, fn ($x) => is_int($x) && $x > $now - $secs));
            if ($t) $data[$k] = $t; else unset($data[$k]);
        }
        $mine = $data[$key] ?? [];
        $allowed = count($mine) < $max;
        if ($allowed) { $mine[] = $now; $data[$key] = $mine; }
        ftruncate($fh, 0); rewind($fh); fwrite($fh, (string) json_encode($data)); fflush($fh);
        return $allowed;
    } finally {
        flock($fh, LOCK_UN); fclose($fh); @chmod($file, 0600);
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    $wantsJson = true;
    header('Allow: POST');
    reply(405, false, 'POST only.');
}

// Same origin (blocks other sites from posting to this form)
$origin = $_SERVER['HTTP_ORIGIN'] ?? ($_SERVER['HTTP_REFERER'] ?? '');
$originHost = parse_url($origin, PHP_URL_HOST);
$selfHost = explode(':', $_SERVER['HTTP_HOST'] ?? '')[0];
if (!$originHost || ($originHost !== $selfHost && $originHost !== $host)) {
    reply(403, false, 'Request rejected.');
}

// Honeypot: people never see this field. A bot gets "ok" and nothing is sent.
if (field('website', 200) !== '') reply(200, true, 'Thank you!');

$name    = oneLine(field('name', 120));
$email   = oneLine(field('email', 200));
$message = field('message', 5000);

$errors = [];
if ($name === '') $errors['name'] = 'Please enter your name.';
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors['email'] = 'Please enter a valid email address.';
if (strlen($message) < 10) $errors['message'] = 'Please write a few more words.';
if ($errors) reply(422, false, 'Please check the marked fields.', $errors);

$salt = hash('sha256', __FILE__ . php_uname());
if (!rateAllow(hash('sha256', $salt . '|' . ($_SERVER['REMOTE_ADDR'] ?? '')), $rateMax, $rateSecs)) {
    reply(429, false, 'Too many messages in a short time. Please try again later.');
}

$body = "New message from the contact form on {$host}\n\n"
    . "Name:  {$name}\nEmail: {$email}\nTime:  " . gmdate('Y-m-d H:i') . " UTC\n\n"
    . str_repeat('-', 60) . "\n" . str_replace("\r\n", "\n", $message) . "\n" . str_repeat('-', 60) . "\n"
    . "Reply to this email to answer {$name}.\n";
$headers = [
    'From' => mimeWord($host) . " <{$from}>",
    'Reply-To' => $email,
    'MIME-Version' => '1.0',
    'Content-Type' => 'text/plain; charset=UTF-8',
    'Content-Transfer-Encoding' => 'base64',
    'X-Auto-Response-Suppress' => 'OOF, AutoReply',
];
$sent = function_exists('mail')
    && @mail($to, mimeWord("Contact {$host} – {$name}"), chunk_split(base64_encode(str_replace("\n", "\r\n", $body))), $headers, '-f' . $from);

if (!$sent) {
    error_log('[contact-form] mail() failed, message not sent.');
    reply(500, false, 'The message could not be sent right now. Please try again later.');
}
reply(200, true, 'Thank you! Your message has arrived.');
