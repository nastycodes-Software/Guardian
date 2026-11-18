# Security considerations

## What Guardian protects against

Guardian reduces the risk from **automated and opportunistic attacks** against PHP
applications. Most of the hostile traffic a typical site receives falls into this group:
vulnerability scanners, exploit kits for known CMS and plugin bugs, injection fuzzing,
credential stuffing, content scraping at abusive rates, and reconnaissance for leaked files.
Against a skilled attacker who targets your application specifically, Guardian raises the cost
and gives you an audit trail. It is **not** a substitute for secure code: parameterized
queries, output escaping, authorization checks and updates.

## Threat model and trust boundaries

- **Every part of the request is untrusted**: path, query, body, cookies and headers. Guardian
  only trusts forwarding headers from configured `trusted_proxies`.
- **The storage directory and the secret are trusted.** Anyone who can write to the storage
  directory can unban clients or forge clearance cookies. Anyone who can read the secret can
  forge clearance cookies. Keep both readable and writable only by the PHP user.
- **The configuration file is code.** It is `include`d. Protect it like your application's own
  configuration.

## Failure behaviour

| Situation | Behaviour |
|---|---|
| Internal error while analysing (for example, storage unwritable) | `fail_open: true` (default): the request passes and the error goes to PHP's error log. `fail_open: false`: 503. |
| Configuration cannot be loaded | Always fails open, and the error is logged. A typo must not take the site down. |
| Storage full or corrupt | Same as an internal error. Corrupt state records are discarded, never trusted. |
| Pathological input (huge bodies, deep JSON, thousands of parameters) | Bounded by the `inspect.*` limits. Exceeding a limit is itself a signal. |
| DNS unavailable during crawler verification | Inconclusive. The client is not treated as a verified crawler, is not flagged as fake, and the result is not cached. Only a confirmed match or a definite mismatch is cached, for 24h. |

Fail-open means an attacker who can make Guardian throw also bypasses it. Guardian's own code
paths are covered by tests, and the inputs that reach detectors are bounded. If availability
matters less to you than strict enforcement, set `fail_open: false`.

## Operational risks and how to handle them

**Shared IP addresses (CGNAT, corporate NAT, mobile carriers).** State is kept per IP (per /64
for IPv6). One attacker behind a carrier-grade NAT can therefore get a ban for everyone behind
the same address. Guardian limits this in several ways. Bans are short (10 minutes, doubling
only on repeat offences). Score decays. Browsers are challenged before they are banned, and the
challenge lets a real user through. The ban threshold sits well above the block threshold. For
known shared networks such as offices and partners, use `allow.ips`. Consider raising
`thresholds.ban` and `rate_limit.max` for sites whose audience is mostly behind CGNAT.

**Misconfigured proxies.** If Guardian runs behind a proxy without `trusted_proxies`, every
client appears as the proxy, and one bad client bans everybody. `php bin/guardian status` shows
the proxy setting. After a deployment, check that the log shows real client addresses.

**False positives.** Detectors are tuned for very low false-positive rates on prose, names, code
snippets, URLs and JSON, but no detector is perfect. Roll out in `monitor` mode. Every block
records the signal id and input location, so you can add a precise exception (see
[rules.md](rules.md)). Blocks show an incident id that users can report.

**Rich text and code fields.** CMS editors, forums with code blocks and admin consoles receive
content that genuinely looks like attacks. Exempt those specific inputs, on those specific
paths, from the relevant signal groups, and ideally only for authenticated admin IPs.

**Storage inside the web root.** This is supported with defence in depth (deny files,
non-downloadable `.php` files with an exit preamble, a secret-derived SQLite file name), but
storage outside the web root is strictly better.

## Management

- **Request path.** Nothing of the management plane is in it. Guardian reads its managed policy
  from a local file with its configuration; an unreadable or invalid policy is ignored (and
  logged), never fatal.
- **What a policy can do.** It can tune Guardian within its range: thresholds, mode `protect` or
  `monitor`, lists, narrow exceptions, virtual patches, weights. It cannot switch Guardian off,
  change storage, the secret or trusted proxies, add code, or add an exception for every signal;
  those stay in the configuration file. Whoever can run `guardian policy` can still weaken
  protection within that range, for example with `monitor` mode or allow-list entries.
- **Remote administration.** Guardian has no network interface of its own for administration.
  Tools such as the desktop app use SSH and the CLI, so access is exactly SSH access to the
  server, with its keys, users and logging.
- **Output.** JSON output escapes every non-ASCII and control character, and text output
  neutralises terminal control sequences, because much of what Guardian prints comes from
  attackers. The secret is never printed (`config` redacts it).
- **Audit.** Changes are recorded in a hash-chained audit trail. It makes tampering detectable,
  not impossible, for someone with write access to the files; ship it elsewhere if you need that.

## Known limitations

- **Guardian only sees requests that reach PHP.** Static files, web server errors and requests
  rejected by the web server itself are not observed. Volumetric DDoS must be handled at the
  network level, because by the time PHP runs, the bandwidth is already spent.
- **No response body inspection.** Guardian does not scan output for data leaks, because that
  would require output buffering of the whole response. It observes only the status code.
- **IP-based identity.** Attackers with large proxy or botnet pools spread their requests
  across many addresses. Per-request detection still applies, but behavioural correlation is
  weaker.
- **The proof-of-work slows bots down but does not stop them.** A bot running a real browser
  engine can solve the challenge. It raises the cost per client and filters out simple
  scripts.
- **APCu state is per server and invisible to the CLI.** `bans` and `client` show nothing for
  APCu deployments. Use `sqlite` or `file` if you want CLI visibility or several servers
  sharing state on a shared filesystem.
- **Crawler verification depends on your server's DNS resolver.**
- **The detection corpora are self-authored.** The tuning corpus has 162 attacks and 192
  benign values. The held-out set has 67 attacks and 52 benign values. Results on real traffic
  will differ. See the test results in the project summary and run `composer corpus` yourself.
- **Platform coverage.** Development and automated testing happened on PHP 8.5 on Windows
  (built-in server, CLI). Static analysis checks compatibility with PHP 8.1–8.5. Real
  deployments on Linux with PHP-FPM, Apache and nginx follow standard PHP mechanisms
  (`auto_prepend_file`), but they were not part of the automated tests.

## Reporting a vulnerability in Guardian

Please report security issues to the project owner privately, not in a public issue tracker.
