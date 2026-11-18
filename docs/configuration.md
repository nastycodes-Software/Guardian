# Configuration reference

The configuration is a PHP file that returns an array, `config/guardian.php` by default. You only
need to set what differs from the defaults. Merging works as follows:

- **Associative arrays are merged recursively.** Setting `thresholds.block` keeps the other
  thresholds.
- **Lists replace the default list.** Setting `inspect.headers` replaces the whole header list.

Invalid values raise an error when the config loads, so they do not cause odd behaviour later.
This covers an unknown mode or storage driver, a non-positive threshold, a difficulty outside
1–32, and any malformed regex in allow/deny lists, login paths, recon paths, exceptions or
rules. A configuration that cannot be loaded always fails open: traffic goes through and the
error is written to PHP's error log. `php bin/guardian selftest` and `status` report it.

You can also pass an array or a `Guardian\Config` object to `Guardian::protect()`.

## General

| Key | Default | Description |
|---|---|---|
| `mode` | `protect` | `protect` enforces decisions. `monitor` evaluates and logs (`enforced: false`) but never interferes. `off` disables Guardian. |
| `fail_open` | `true` | If Guardian throws (for example, unwritable storage), the request goes through and the error is logged. `false` returns 503 instead. |
| `secret` | `null` | HMAC key for challenge tokens and clearance cookies. `null` generates 32 random bytes once into `<storage>/secret.php`. Set an explicit value, for example from an environment variable, when several servers share clearance cookies. |
| `trusted_proxies` | `[]` | IPs and CIDRs of reverse proxies whose forwarding headers are trusted. |
| `client_ip_header` | `X-Forwarded-For` | Header that carries the client address from a trusted proxy. |
| `ipv6_prefix` | `64` | IPv6 clients are tracked per network prefix, because one host controls a whole /64. |

## `storage`

| Key | Default | Description |
|---|---|---|
| `driver` | `auto` | `auto` uses `sqlite` if `pdo_sqlite` is loaded, otherwise `file`. `apcu` keeps state in shared memory: fastest, but lost on restart and per server, and the CLI cannot see it. `memory` is for tests only. |
| `path` | `null` | Directory for state, logs and the secret. `null` means `<guardian>/var`. Prefer a path outside the web root. |
| `gc_probability` | `0.001` | Chance per request of purging expired state. `php bin/guardian purge` does the same from cron. |

## `allow` / `deny`

Each has `ips` (IPs or CIDRs), `paths` (regexes on the decoded path) and `user_agents` (regexes).

Path regexes are tested against two forms of the path: the client's spelling and the path as a
web server routes it (dot segments resolved, `//` and `\` folded). A **deny** entry applies when
either form matches, an **allow** entry only when both match. So `/health/../search` is not
allow-listed by `#^/health#`, and `//admin` or `/static/../admin` is denied by `#^/admin#`. The
same rule covers `rate_limit.login.paths` and rule paths (either form) and exception paths
(both forms).

- An **allow** match skips Guardian completely. Use it for monitoring, health checks and your
  office. Do not allow-list by user agent unless you accept that anyone can send that user agent.
- A **deny** match blocks immediately (`policy.deny_*`).

## `thresholds`

| Key | Default | Meaning |
|---|---|---|
| `block` | `70` | Request anomaly score at which a single request is refused (403). |
| `challenge` | `60` | Client threat score at which browser navigations must solve the proof-of-work. |
| `ban` | `150` | Client threat score at which the client is banned. |

## `reputation`

| Key | Default | Description |
|---|---|---|
| `half_life` | `900` | Seconds for a client's threat score to halve. |
| `ban_duration` | `600` | Length of the first ban in seconds. It doubles for each repeat offence. |
| `ban_max_duration` | `86400` | Upper limit for a ban. |
| `strike_reset` | `86400` | Repeat offences are forgotten after this many seconds without a ban. |
| `multi_vector_categories` | `3` | Number of different attack categories within an hour that adds… |
| `multi_vector_bonus` | `50` | …this much threat. |
| `state_ttl` | `86400` | Lifetime of a client record with history. Clean clients expire much sooner. |

## `rate_limit`

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | |
| `window` / `max` | `60` / `300` | Requests per window per client that reach PHP. Static files served by the web server do not count. |
| `penalty` | `5` | Threat added per throttled request. A client that keeps flooding ends up banned. |
| `login.paths` | WordPress, xmlrpc, `/login`, `/signin`, `/auth`, Joomla admin | Regexes for login endpoints. |
| `login.window` / `login.max` | `300` / `10` | POSTs to login paths per window. |
| `login.penalty` | `10` | |

## `behavior`

| Key | Default | Description |
|---|---|---|
| `not_found_threshold` | `20` | 404 responses tolerated (a decaying count) before each further 404 scores. |
| `not_found_half_life` | `300` | |
| `not_found_penalty` | `8` | |
| `auth_failure_threshold` | `5` | Failed logins tolerated. Failures come from `Guardian::reportFailedLogin()` or from 401/403 responses to POSTs on login paths. |
| `auth_failure_half_life` | `900` | |
| `auth_failure_penalty` | `15` | |
| `error_penalty` | `10` | Added when a request that carried attack signals produced a 5xx, because the payload probably reached something. |

## `challenge`

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | When `false`, clients above the challenge threshold are allowed until they reach the ban threshold. |
| `difficulty` | `16` | Leading zero bits of SHA-256: about 65,000 hashes, a fraction of a second in a browser. It increases automatically for more suspicious clients… |
| `max_difficulty` | `20` | …up to this value (about 1M hashes). |
| `token_ttl` | `300` | Seconds a challenge stays solvable. |
| `clearance_ttl` | `3600` | Lifetime of the clearance cookie. It is bound to the client and its user agent. |
| `cookie` | `__guardian_clearance` | Cookie name. |
| `verify_crawlers` | `true` | Verify user agents of the Google, Bing, Apple, DuckDuckGo, Yandex and Baidu crawlers by forward-confirmed reverse DNS against the domains only the search engine controls (for Google `googlebot.com` and `google.com`, not the cloud-customer domain `googleusercontent.com`). Results are cached for 24h per address and crawler. Lookups happen only for clients claiming to be crawlers. |

The challenge is only offered to requests that look like browser page navigations. XHR, API
and asset requests from a challenged client get a 429 with `Retry-After`.

## `inspect`

| Key | Default | Description |
|---|---|---|
| `query`, `body`, `cookies`, `path`, `files`, `keys` | `true` | Input sources to inspect. `keys` covers parameter names (`?$where=`, `a[__proto__]`). |
| `headers` | `user-agent`, `referer`, `x-forwarded-for`, `x-forwarded-host`, `x-real-ip`, `origin`, `x-api-version`, `accept-language` | Headers whose values are inspected like inputs. |
| `max_inputs` | `1000` | Inputs inspected per request. Beyond that, the request scores `protocol.too_many_inputs`. |
| `max_value_length` | `65536` | Longer values are inspected completely, in overlapping windows of this size, so padding cannot hide a payload anywhere in the value. |
| `max_scan_bytes` | `1048576` | Bytes of such over-long values inspected per request. Beyond the budget only the tail of a value is inspected, and the request scores `protocol.inspection_limit`. |
| `max_body_bytes` | `1048576` | Raw (non-form) bodies are read up to this size. A longer body scores `protocol.inspection_limit`, except binary media types (`image/*`, `audio/*`, `video/*`, `application/octet-stream`, archives, PDF), whose head and tail only are inspected. |
| `max_json_depth` | `32` | |

Form and JSON bodies are parsed. `php://input` stays readable for your application.

## `detectors`

Each detector can be turned off: `sqli`, `xss`, `traversal`, `command`, `code` (covers PHP, SSTI,
expression languages, JNDI and XXE), `ssrf`, `crlf`, `nosql`, `upload`, `protocol`, `recon`,
`bot`. To silence a single signal or a single path, use `weights` or `exceptions` instead
([rules.md](rules.md)).

## `protocol`

| Key | Default | Description |
|---|---|---|
| `allowed_methods` | GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS | Other methods score. TRACE/TRACK/DEBUG always score high. |
| `max_uri_length` | `4096` | |
| `expected_hosts` | `[]` | Globs such as `example.com` or `*.example.com`. When set, other `Host` headers score. This catches scanners addressing the IP directly and host header attacks. |

## `recon`

| Key | Default | Description |
|---|---|---|
| `extra_paths` | `[]` | `regex => score` for your own sensitive paths. |
| `ignore_paths` | `[]` | Regexes for probe-like paths that really exist on your site, such as a deliberate `/phpinfo.php` on an intranet. |

## `weights`, `exceptions`, `rules`

See [rules.md](rules.md).

## `response`

| Key | Default | Description |
|---|---|---|
| `block_status` | `403` | |
| `show_incident_id` | `true` | Show the incident id on block pages. |
| `block_template` | `null` | Path to a PHP file rendering your own block page. It receives `$status`, `$title`, `$message`, `$incident`, `$retryAfter` and `$action`. Escape them before output. |
| `contact` | `null` | Contact shown on block pages. |

Clients that ask for JSON get JSON bodies instead of HTML:
`{"error": "request_blocked" | "rate_limited", "message": …, "incident": …, "retry_after": …}`.

## `headers`

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | |
| `remove` | `['X-Powered-By']` | Headers removed from every response. |
| `set` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin` | Added only if the application did not set them itself. |
| `hsts` | `false` | For example `'max-age=31536000; includeSubDomains'`. Sent only over HTTPS. Enable it only when the whole site, including subdomains, is HTTPS. |
| `session_hardening` | `true` | If no session is active yet, sets `session.use_strict_mode`, `use_only_cookies`, `cookie_httponly` and, on HTTPS, `cookie_secure`. Your application can still change them afterwards. |

## `log`

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | |
| `path` | `null` | `null` means `<storage>/log`. |
| `level` | `signal` | `action` logs only enforced or would-be-enforced decisions. `signal` also logs allowed requests that carried signals, which is useful while tuning. |
| `retention_days` | `14` | |
| `php_error_log` | `false` | Also write one line per enforced decision to `error_log()`, for example for fail2ban or a SIEM. |

Log files are JSON Lines (`guardian-YYYY-MM-DD.log.php`). Each record has `time`, `incident`,
`action`, `enforced`, `mode`, `reason`, `ip`, `client`, `method`, `host`, `uri`, `ua`,
`request_score`, `client_score`, `retry_after` and `signals`. Each signal has its id, category,
score, message, input location and a truncated excerpt.

## `management`

| Key | Default | Description |
|---|---|---|
| `policy` | `true` | Apply the managed policy written by `guardian policy` (or the desktop app through it). `false` ignores it: the configuration file alone applies. |
| `policy_dir` | `null` | `null` means `<storage>/policy`. |

The managed policy is a validated, versioned layer on top of this file. It can change most of
the options above, but never `mode: off`, `storage`, `secret`, `trusted_proxies`,
`client_ip_header` or callable rules. See [management.md](management.md#managed-policy).
