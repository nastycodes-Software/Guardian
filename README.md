<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.png">
  <img src=".github/readme/banner-light.png" alt="Guardian — stops attacks before they reach your code, right inside PHP.">
</picture>

<p>
  <a href="#requirements"><img src="https://img.shields.io/badge/PHP-8.1%2B-14130F?style=flat-square" alt="PHP 8.1+"></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/dependencies-none-14130F?style=flat-square" alt="No dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-14130F?style=flat-square" alt="MIT license"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/status-1.0_·_stable-FF4A1C?style=flat-square" alt="Status: 1.0, stable"></a>
</p>

**Guardian is a self-contained security layer for PHP.** It runs inside your PHP process in front of any site — a framework app, WordPress, a legacy codebase or a single script — and stops injection attacks, scanners, credential guessing, abusive bots and request floods before they reach your code. No external service, no cloud account, no subscription, no rule feed and no runtime dependencies.

Guardian judges every request in its context and every client over time. Each decision is explained, and day-to-day administration — policies, bans, reports, updates — happens over the command line, locally or over SSH, without editing code.

```php
// php.ini, .user.ini or the FPM pool: auto_prepend_file = "/path/to/guardian/guardian.php"
// ...or as the first line of your front controller:
require '/path/to/guardian/guardian.php';
```

## Highlights

- **Context, not keywords** — inputs are lexed as SQL in three quoting contexts; `O'Reilly` passes, `1' OR '1'='1` does not. The other detectors look for structure the same way.
- **Evasion is evidence** — URL, HTML, `\x`/`\u`, full-width and overlong encodings are decoded, and a payload that only appears after decoding scores extra.
- **Clients, not just requests** — decaying threat scores, 404 bursts, failed logins, rate abuse and recon-then-attack add up to challenges and bans.
- **Graduated, explainable responses** — allow, proof-of-work challenge, throttle, block or ban, each with its signals under an incident id shown on the block page.
- **No CAPTCHAs, no tracking** — a stateless SHA-256 proof-of-work for browsers and forward-confirmed DNS for crawlers.
- **Managed without code edits** — versioned policies with rollback, a tamper-evident audit trail, health checks, an HTML report and JSON from every command.

## Requirements

PHP 8.1+ (tested on 8.5, analysed for 8.1–8.5) with any SAPI that runs PHP per request: PHP-FPM, Apache mod_php, CGI or the built-in server. No extension is required — `pdo_sqlite` is used for state when available, with a fallback to plain files, and `mbstring` when present.

## Installation

```bash
git clone https://github.com/nastycodes-Software/Guardian.git guardian
cd guardian

php bin/guardian install --mode=monitor --storage=/var/lib/guardian
php bin/guardian selftest
php bin/guardian check "GET /search?q=1' OR '1'='1"
```

Then point `auto_prepend_file` at `guardian.php` (see [installation](docs/installation.md)). Watch `php bin/guardian log` for a few days in monitor mode and switch `mode` to `protect`. For development, run `composer install`, then `composer test`, `composer analyse` and `composer corpus`.

## Documentation

The full documentation lives in [`docs/`](docs/):

- [Installation](docs/installation.md) — integration methods, proxies, rollout
- [Configuration](docs/configuration.md) — every option
- [Architecture](docs/architecture.md) — the pipeline, scoring and design decisions
- [Security considerations](docs/security.md) — threat model, failure behaviour and limitations
- [Rules, exceptions and tuning](docs/rules.md) and the [command line](docs/cli.md)
- [Application API](docs/api.md) — reporting failed logins, adapters, custom integrations
- [Managing installations](docs/management.md) — managed policy, audit trail, JSON interface, updates and rollback

## License

Guardian is released under the [MIT license](LICENSE).

<br>

<a href="https://nasty.codes">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/nasty-codes-dark.svg">
    <img src=".github/readme/nasty-codes-light.svg" alt="nasty.codes" height="22">
  </picture>
</a>
