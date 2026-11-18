# Command line

```sh
php bin/guardian <command> [options]      # global option: --config=FILE
```

The CLI reads the same configuration as the web side: `--config`, then the `GUARDIAN_CONFIG`
environment variable, then `config/guardian.php`. Run it as the web server user, or as a user
with access to the storage directory, so it sees the same state.

| Command | Purpose |
|---|---|
| `install [--mode=protect\|monitor] [--storage=PATH] [--webroot=DIR [--write-user-ini]]` | Create `config/guardian.php` (never overwritten), prepare storage and the secret, and print how to enable Guardian. |
| `status` | Configuration summary, storage driver and health, recent activity. |
| `selftest` | Checks PHP version, extensions, storage read/write, the secret and proof-of-work round trip, and the detection engine against known attacks and known-benign requests. Exit code 1 if anything fails. |
| `check "METHOD URI" [--header="Name: value"]... [--body=DATA] [--ip=IP]` | Explain the decision for a request, using the current config and a fresh, in-memory client (stored state is not touched). Lists every signal with its score, input location and excerpt. Exit code 0 when allowed, 2 otherwise. |
| `bans` | List active bans. |
| `ban IP [SECONDS] [--reason=TEXT]` | Ban a client manually. |
| `unban IP` | Lift a ban and reset the client's threat score. |
| `client IP` | Show the tracked state: score, counters, categories, strikes. |
| `log [--limit=N] [--action=block\|ban\|challenge\|throttle\|allow] [--ip=IP]` | Show recent events. |
| `report [--days=N]` | Summary of the event log: events per action, attack categories, top signals, top clients. |
| `report --html=FILE [--days=N]` | Write the same period as one self-contained HTML page (German, nasty.codes design): figures, timeline, active bans, attack types, clients, signals, attacked paths and the latest 500 events with filter and search. Up to 31 days. See below. |
| `purge` | Delete expired state and log files older than `log.retention_days`. |
| `bench [--iterations=N]` | Measure per-request overhead for typical requests with each available store. |
| `version` | Print the version. |
| `policy show\|set\|unset\|allow\|deny\|unlist\|export\|import\|validate\|history\|rollback\|clear` | Edit the managed policy. See below. |
| `audit [--limit=N]`, `audit verify` | Show the installation's audit trail, or check its hash chain (exit code 2 when it was tampered with). |
| `health [--json]` | Health checks: storage and disk space, event log, PHP support, mode, fail-open, proxies, managed policy. Exit code 2 when a check fails. |
| `events [--cursor=FILE:OFFSET\|start\|end] [--limit=N]` | New events after a cursor, as JSON, with the next cursor. Poll it to follow the log. |
| `clients [--banned] [--search=TEXT] [--limit=N]` | Tracked clients as JSON, banned and most threatening first. |
| `config`, `config validate FILE` | The configuration by layer as JSON (secret redacted); check a configuration file, with the managed policy, before using it. |

`ban` and `unban`, and every `policy` change, are recorded in the installation's audit trail
with the operating-system user who ran them.

## Examples

```sh
# Why was this blocked?
php bin/guardian log --action=block --limit=20
php bin/guardian check "POST /contact" --header="Content-Type: application/x-www-form-urlencoded" --body="message=Hi, I'm from O'Reilly & sons"

# A customer behind a shared office IP was banned
php bin/guardian client 203.0.113.50
php bin/guardian unban 203.0.113.50

# Housekeeping (cron), e.g. hourly
php bin/guardian purge
```

`--body` is sent as the raw request body, so set the matching `Content-Type` header for
form or JSON bodies.

The `apcu` store lives in the web server's memory, so the CLI cannot see it.
`bans`, `client` and `unban` then have nothing to work with.

## HTML report

```sh
php bin/guardian report --html=/tmp/guardian.html --days=7
```

The page needs nothing but a browser: no server, no external fonts or scripts, no cookies.
A Content-Security-Policy limits it to its own inline style and script, and every logged value
is escaped, because the event log is full of attacker input. Fonts are taken from the system
when installed (Bricolage Grotesque, Instrument Sans, Instrument Serif, JetBrains Mono) and fall
back to system fonts otherwise.

The report lists client addresses and request details, so the file is written with mode `0640`.
Run the command as the web server's user, like every other command that reads the storage, and
copy the file somewhere you can download it from. Do not put it in a web root.

## Managed policy

```sh
php bin/guardian policy show [--json]
php bin/guardian policy set thresholds.block 90        # without a valid key, lists all keys
php bin/guardian policy unset thresholds.block
php bin/guardian policy deny ip 198.51.100.0/24 --expires=7d --note="scanner range"
php bin/guardian policy allow path '#^/webhooks/#'      # ip, path or ua
php bin/guardian policy unlist deny.ips 198.51.100.0/24
php bin/guardian policy export [FILE] | import FILE | validate FILE
php bin/guardian policy history
php bin/guardian policy rollback REVISION
php bin/guardian policy clear
```

Changes take effect with the next request. See [management.md](management.md#managed-policy).

## JSON output

`--json` on `health`, `report`, `log`, `bans`, `client`, `check`, `policy show`, `policy history`,
`audit` and `audit verify` (and always for `events`, `clients`, `config` and `policy schema`)
prints one line of JSON with every non-ASCII and control character escaped. `report --html=-`
writes the HTML report to standard output. The fields are listed in
[management.md](management.md#json-interface).
