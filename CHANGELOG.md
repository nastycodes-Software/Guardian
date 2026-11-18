# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [1.0.0] - unreleased

The first release.

### Added

- Bootstrap for `auto_prepend_file` or `require`, plus a standalone PSR-4 autoloader. No runtime
  dependencies.
- Context-aware detectors:
  - SQL injection, using a SQL lexer and context-breakout analysis
  - XSS
  - path traversal and file inclusion
  - command injection
  - code injection: PHP, object injection, SSTI, OGNL/SpEL, JNDI and XXE
  - SSRF
  - CRLF
  - NoSQL injection
  - malicious uploads
  - protocol anomalies
  - reconnaissance and scanners
  - bot heuristics
- Multi-layer input normalization, with a signal for evasion through encoding.
- Per-client behavioural engine:
  - decaying threat score
  - sliding-window rate limits for general traffic and logins
  - 404 and auth-failure correlation from real response codes
  - multi-vector and recon-then-attack correlation
  - escalating bans
- Stateless HMAC proof-of-work challenge with clearance cookies bound to the client and user agent.
- Crawler verification by forward-confirmed reverse DNS.
- Allow and deny lists, exceptions, weights, and declarative and callable rules (virtual patches).
- Storage drivers: SQLite, file, APCu and memory.
- JSONL event log with incident ids and retention.
- Security header and session hardening.
- Application API:
  - `reportFailedLogin()`, `reportSuspicious()` and `currentDecision()`
  - `create()`, `handle()` and `observe()` for adapters
- CLI commands: `install`, `status`, `check`, `bans`, `ban`, `unban`, `client`, `log`,
  `report`, `purge`, `selftest` and `bench`.
- `report --html=FILE`: the event log of up to 31 days as one self-contained HTML page.
- Managed policy: a validated, versioned layer of settings, lists, exceptions, virtual patches and
  weights on top of the configuration file, with expiring entries, history and rollback. Edited
  with `guardian policy`; ignored (and logged) when invalid; disabled
  with `management.policy: false`. It cannot switch Guardian off or change storage, secrets or
  trusted proxies.
- Tamper-evident audit trail per installation (`guardian audit`, `guardian audit verify`). `ban`,
  `unban` and policy changes are recorded with who made them.
- `guardian health`: health checks for monitoring.
- `--json` for `health`, `report`, `log`, `bans`, `client`, `check`, `policy show|history`,
  `audit` and `audit verify`; new `events` (follow the event log with a cursor), `clients`,
  `config` (configuration by layer, secret redacted), `config validate FILE` and `policy schema`;
  `report --html=-` writes the HTML report to standard output. JSON is printed on one line with
  every non-ASCII and control character escaped.
- A release layout (`releases/`, `current`, links for `guardian.php` and `bin`) for updates and
  rollback without a gap, documented in `docs/management.md`.
- Tests:
  - unit tests
  - attack and benign corpora, including a held-out set
  - end-to-end tests against PHP's built-in server
  - managed policy (validation, limits, expiry, rollback, invalid overlays), audit trail
    tampering and the JSON interface
  - PHPStan level 6 for PHP 8.1–8.5

### Security

- Path-based policy is evaluated on the normalized path as well as on the client's spelling.
  Before, `/health/../search` inherited an allow-list entry for `/health`, `//admin` or
  `/static/../admin` escaped a deny entry for `/admin`, `//wp-login.php` escaped the login rate
  limit, and `/admin/posts/../../search` inherited the exceptions of `/admin/posts/`.
- Proof-of-work solutions are single-use. Before, one solved challenge could be replayed until the
  token expired, and every replay halved the client's threat score, which let an attacker
  interleave replays with attacks and never reach the ban threshold. Solution submissions now
  also pass deny lists, bans and rate limits instead of skipping the engine.
- Values longer than `inspect.max_value_length` are inspected completely, in overlapping windows,
  up to the new per-request budget `inspect.max_scan_bytes`. Before, only the first and last
  32 KiB were inspected, so padding on both sides hid a payload in the middle. Bodies cut at
  `inspect.max_body_bytes` and values past the budget now score `protocol.inspection_limit`, as
  the documentation already promised.
- Crawler verification no longer accepts `googleusercontent.com` reverse DNS for Googlebot. Every
  Google Cloud VM resolves to `*.bc.googleusercontent.com` and forward-confirms, so any attacker
  with a VM and a Googlebot user agent skipped the proof-of-work challenge. Verification results
  are now cached per crawler, so an address verified as one search engine is not taken as
  another.
- The CLI neutralises terminal control characters (C0, DEL, C1) in everything it prints. User
  agents, URIs, ban reasons and input names come from clients, and `client`, `bans`, `log` and
  `check` printed them unfiltered, so an ESC sequence in a User-Agent could rewrite the
  operator's terminal.
