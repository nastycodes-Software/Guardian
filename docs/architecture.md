# Architecture

## Request lifecycle

```
auto_prepend_file / require guardian.php
        │
        ▼
Guardian::protect()        (skipped on the CLI; mode=off returns early)
  │  Request::fromGlobals  — immutable snapshot; client IP via trusted proxies only
  │
  ├─ clearance proof POST? ── ProofOfWork::verify ─► 204 + clearance cookie
  │
  ▼
Engine::process(request, hasClearance)
  1. allow lists  ──────────────► ALLOW (nothing else runs)
  2. deny lists   ──────────────► BLOCK
  3. active ban   ──────────────► BAN   (short-circuit, no analysis)
  4. Analyzer     → signals, request score
  5. one atomic store update for the client:
       decay threat score · rate windows · attack categories (multi-vector,
       recon→attack) · add request threat · ban check
  6. decision: BAN ▸ BLOCK (score ≥ block) ▸ THROTTLE ▸ CHALLENGE ▸ ALLOW
        │
        ▼
mode=monitor → log only        mode=protect → Responder sends 403/429/challenge, exit
        │
        ▼
application runs ─► header_register_callback: security headers
        │
        ▼
shutdown function: Engine::observeResponse(status)
       404 bursts · 401/403 on login POSTs · 5xx after attack signals
```

Guardian handles a blocked request completely before your application loads, so blocked
requests cost your application nothing. An allowed request leaves no trace in the application
except the hardened headers. `$_GET`, `$_POST` and `php://input` are left as they were.

## Analysis pipeline

1. **InputCollector** flattens everything an attacker controls into `Input` objects that carry a
   source and a name. That includes the path, query, form and JSON body (nested), raw bodies,
   cookies, the configured headers, upload file names and unusual parameter *names*. Each input
   has a location such as `query:id`, `body:user.name`, `cookie:sid`, `header:user-agent` or
   `query:$ne#key`. Exceptions and logs use these locations. Oversized values are inspected as a
   head and a tail window. Input limits produce a signal of their own rather than silently
   skipping data.
2. **Normalizer** produces decoded variants of each value: URL, double URL, `%uXXXX`, HTML
   entities (with or without the `;`), `\xNN`/`\uNNNN`, full-width forms, overlong UTF-8,
   comment and NUL stripping. Each detector sees the raw value and each variant.
3. **Input detectors** (SQL, XSS, traversal, command, code, SSRF, CRLF, NoSQL) inspect each
   variant. If something is detected only in a decoded variant, an `evasion.encoding` signal is
   added.
4. **Request detectors** (protocol, recon, bot, upload) look at the request as a whole.
5. **Custom rules**, then **dedupe** (the highest score per signal id), then **exceptions**,
   then **weights**.
6. **Request score** = the sum, over categories, of the highest signal score in each category.
   Five weak SQL hints therefore do not add up to a block, but a solid SQLi signal plus a
   traversal signal does.

### Signals

A `Signal` has an id (`sqli.union`), a category, a score, a human-readable message, the input
location and an excerpt. Scores are chosen so that:

- **≥ 70** (block) means the input is unambiguous on its own: it parses as an attack in its
  context.
- **35–60** means suspicious. It blocks only when combined with something else, but it raises
  the client's threat score.
- **≤ 25** means a heuristic, such as header inconsistencies or HTTP libraries. A heuristic
  never blocks by itself. This is enforced by tests.

### Why context analysis for SQL

The SQL detector does not look for words like `UNION` or `OR`. It tokenizes the value with a
forgiving SQL lexer three times, treating it as a raw/numeric value, a single-quoted string and a
double-quoted string. Quoted contexts are lexed with both backslash-escape and SQL-standard
quoting semantics. Then it asks whether the value **escapes** its context and **continues** with
SQL that would execute: a tautology, `UNION SELECT`, a stacked statement, a time function or a
comment that truncates the rest of the query.

`O'Reilly` escapes a single-quoted context, but `Reilly` is not a SQL continuation.
`it's 1 OR 2 things` has no comparison structure. `1' OR '1'='1` escapes the context and forms a
boolean tautology that closes cleanly against the original trailing quote. This is the main
source of Guardian's low false-positive rate on prose, names, code snippets and search terms.

The other detectors follow the same principle. XSS requires a tag, a handler or a URL scheme in
a position where a browser would act on it. Command injection requires a shell metacharacter
followed by something that is actually a command, with special handling for English words that
are also commands (`cat`, `more`) and for markdown code spans. Traversal requires walking
upwards into a meaningful target.

## Behaviour and correlation

All client state is in one record per client (`c:<ip>`, or `c:<ipv6 /64>`). The record is
updated with **one atomic read-modify-write per request**. With SQLite this is
`BEGIN IMMEDIATE`, a single row and WAL mode. With files, `flock` on the client's own file.
With APCu, a short-lived per-key lock entry.

| Field | Purpose |
|---|---|
| `rep`, `t` | Threat score and when it was last decayed. It decays exponentially with `reputation.half_life`, so old misbehaviour fades instead of falling off a cliff. |
| `rw`, `lw` | Two-bucket sliding-window counters for general and login rate limits. They are smooth at window boundaries and need O(1) memory. |
| `nf`, `af` | Decaying 404 and auth-failure counters. Penalties apply only above a threshold, so a broken link or a mistyped password costs nothing. |
| `cats` | Attack categories seen in the last hour. At 3 or more: `behavior.multi_vector`, +50. |
| `ra` | Recon was seen. A later real attack adds `behavior.recon_then_attack`. |
| `ban`, `strikes`, `lastBan` | Ban expiry and repeat offences. The duration doubles per strike, up to the configured maximum. |

Each request's score is added to the client's threat score, which then decays. A single
false positive (≥ 70) stays well below the ban threshold (150) and fades with the half-life.
A scanner that is blocked over and over reaches a ban within a few requests.

Records of clean clients expire after twice the longest window. Records with history are kept
for `state_ttl`. Storage therefore stays proportional to recent, interesting clients rather
than to all traffic.

## Proof-of-work challenge

```
token = base64url(clientKey | difficulty | expiry | random) . HMAC(secret, …)
client finds nonce: leading_zero_bits(SHA-256(token . nonce)) ≥ difficulty
POST X-Guardian-Solution: token|nonce   →   policy (deny lists, bans, rate limits),
                                            verify HMAC, expiry, client, work, not spent before
→ 204, Set-Cookie: clearance = HMAC(secret, clientKey | UA hash | expiry)
```

- **Stateless issuing, single-use solutions.** No pending challenges are stored, so challenge
  floods cannot exhaust storage. Only the id of a challenge that was actually solved is kept,
  until the token expires, so one solution cannot be replayed to mint more clearances or to keep
  halving the threat score.
- **Not a side door.** A solution submission passes deny lists, bans and rate limits like any
  other request before it is verified.
- **Bound to the client and the user agent.** A clearance cookie cannot be harvested and replayed
  from a different address or a different bot.
- **Tamper-proof.** The difficulty is inside the HMAC.
- **Adaptive.** More suspicious clients get more work, up to `max_difficulty`.
- Solving halves the threat score. The page itself is a static HTML page with a pure-JS SHA-256
  implementation behind a nonce-based CSP. It has no external resources. A `<noscript>` notice
  explains the requirement.

Clearance stops further challenges. It does **not** bypass blocking or banning: an attack sent
with a valid cookie is still blocked.

## Storage

| Driver | Per-update cost (measured, Windows, PHP 8.5) | Notes |
|---|---|---|
| `sqlite` | ~0.04 ms | Default when `pdo_sqlite` is present. One file whose name is derived from the secret. |
| `file` | ~3 ms on Windows, dominated by antivirus scanning of `.php` writes | One file per client, sharded into 256 directories, `flock`. Not measured on Linux. |
| `apcu` | in memory | Fast but per server and lost on restart. The CLI cannot see web-SAPI state. |
| `memory` | — | Tests. |

The figures were measured with `bin/guardian bench`.

Every file Guardian writes is a `.php` file that starts with `<?php exit; ?>`, so the web server
never serves its contents. Storage directories also get `.htaccess`, `web.config` and
`index.html` deny files.

## Design decisions

- **Runs in-process, not as a proxy.** This works on shared hosting and needs no new
  infrastructure. The cost is that Guardian only sees requests that reach PHP. Static files and
  web server errors are out of scope (see [security.md](security.md)).
- **Score per category, then per client.** A single combined score per request would either
  overreact to noise or underreact to slow attacks. Two layers with decay correlate across
  requests without long memory.
- **Response observation.** Many automated attacks are only visible in their effect: 404
  sweeps, login failures, 5xx responses after payloads. Observing the response status at
  shutdown captures this without application changes.
- **Fail-open by default.** A security layer that takes the site down on a disk error is a
  liability. Operators who prefer fail-closed can set `fail_open: false`.
- **No rule feed or updates from outside.** The detectors are structural, so they need no
  signatures for every CVE. Site-specific virtual patches go in `rules`.
- **No dependencies.** Guardian runs inside every request of your application. Each dependency
  would add attack surface and version conflicts with the host application.

## Management

Managed policies, the audit trail and the JSON interface are built around one rule: **nothing of
the management plane is in the request path.**

```
            config file ─┐
                         ├─► Config ─► Engine ─► decision          (every request, in-process)
  <storage>/policy/active.php ┘
        ▲                                   │
        │ writes (validated, versioned)     ▼ appends
  guardian policy (CLI, scripts,      <storage>/log, audit/      (read by guardian events,
  the desktop app over SSH)                                        log, report, audit)
```

- **Managed policy.** `Config::fromFile()` applies `<storage>/policy/active.php`, a compiled
  overlay, on top of the configuration file (settings replace, lists append, weights merge;
  expired entries are skipped). Writers validate a policy by loading a configuration with it
  before saving it atomically, and an overlay that fails to load is ignored. `PolicyDocument`
  defines what a policy may contain, `PolicyCompiler` turns it into the overlay, `PolicyStore`
  keeps revisions.
- **Following the event log.** `EventReader` reads the daily log files from a cursor of file and
  offset, so a poller (`guardian events`) never reads a line twice or half.
- **One code path.** `Installation` is an installation as its administrators see it; every CLI
  command goes through it, so every change records the same audit entries and applies the same
  validation. Tools such as the desktop app use the CLI and nothing else.

## Code map

| Path | Responsibility |
|---|---|
| `src/Guardian.php` | Kernel: bootstrap, challenge endpoint, response, application API |
| `src/Engine.php` | Decision logic, client state updates, response observation |
| `src/Config.php` | Defaults, merge and validation |
| `src/Http/` | Request snapshot, client IP resolution, responses and pages |
| `src/Inspection/` | Input collection and normalization |
| `src/Detection/` | Detectors, the SQL lexer, rules, signals |
| `src/Analysis/` | Pipeline orchestration, exceptions, weights |
| `src/Behavior/ClientTracker.php` | Decay, sliding windows, correlation, bans |
| `src/Challenge/` | Proof-of-work and crawler verification |
| `src/Storage/` | SQLite, file, APCu and memory stores |
| `src/Logging/EventLog.php` | JSONL events, rotation |
| `src/Hardening/` | Response headers, session settings |
| `src/Cli/` | `bin/guardian`; `ManagementCommands` for `policy`, `audit`, `health`, `events`, `clients` and `config` |
| `src/Report/` | Self-contained HTML report |
| `src/Management/Policy/` | Managed policy: schema and validation, compiler, versioned store |
| `src/Management/Audit/`, `Events/` | Installation audit trail; incremental event log reader |
| `src/Management/Installation.php`, `Health.php` | One installation as its administrators see it: state, clients, bans, policy, configuration layers, health |
