# php-contact-form

A contact form handler in one PHP file, for plain shared hosting: no Composer, no database, no SMTP library, no third-party service. It sends mail with PHP's built-in `mail()`.

## What it does

- Same-origin check: only your own pages can post to it.
- Honeypot field: bots that fill it get "ok", and nothing is sent.
- Rate limit: 3 messages per 15 minutes per visitor. The IP address is never stored, only a salted SHA-256 hash, in one temp file.
- Length limits and email validation. Header injection is blocked: name and email are reduced to one line, the email must pass `FILTER_VALIDATE_EMAIL`, and the subject is MIME-encoded.
- Works with JavaScript (JSON answer shown under the button) and without it (normal post and redirect back).

## Setup

1. Copy `contact.php` and `index.html` to your web space.
2. Edit the configuration lines at the top of `contact.php`: `$to`, `$from`, `$host`, `$formPage`.
3. Use a `$from` address on your own domain, so SPF passes and the mail does not land in spam.

Requires PHP 8.1 or newer and a host where `mail()` works (most shared hosts).

## Test

```
php tests/smoke.php
```

It starts PHP's built-in server and checks each answer: GET refused, foreign or missing origin refused, honeypot, invalid fields, and the rate limit. Locally `mail()` is usually not set up, so a valid message returns 500 there. That is expected.

## Limits

- If the temp file cannot be opened or locked, the rate limit lets the message through (fails open).
- Browsers or proxies that strip both `Origin` and `Referer` headers are refused.
- `mail()` gives no delivery report. Check your mailbox and your host's mail log after setup.

## License

MIT
