# Managing installations

Guardian is administered through its command line, on the server it protects. Beyond the
configuration file, three things make day-to-day administration possible without editing code:

- **Managed policy**: settings, lists, exceptions, virtual patches and weights as a validated,
  versioned layer on top of the configuration file.
- **Audit trail**: a tamper-evident record of who changed what.
- **Machine-readable output**: every command that reads something prints JSON with `--json`, so
  scripts and tools can administer Guardian through the CLI.

The **Guardian desktop app** (a separate project) builds on exactly this: it connects to your
servers over SSH and runs these commands, and it installs, updates and rolls back Guardian with
the [release layout](#release-layout-for-updates-and-rollback) described below. Nothing on the
server has to be installed or opened for it beyond SSH access.

None of this is in Guardian's request path. A protected request never waits for the CLI, a tool
or the network: the managed policy is a local file that Guardian reads with its configuration.

1. [Managed policy](#managed-policy)
2. [Audit trail](#audit-trail)
3. [Health checks](#health-checks)
4. [JSON interface](#json-interface)
5. [Release layout for updates and rollback](#release-layout-for-updates-and-rollback)

## Managed policy

The configuration file stays the source of truth for everything structural. The managed policy is
a layer on top of it, for the things operators change day to day:

| Part | Applied as | Examples |
|---|---|---|
| Settings | replace the file's value | `mode` (`protect` or `monitor`), thresholds, rate limits, challenge, detectors, ban durations |
| Lists | appended to the file's lists | allowed and denied IPs, paths and user agents; recon ignore paths; login paths; expected hosts |
| Exceptions | appended | "ignore `xss.*` in `body:content` on `^/cms/save$`" |
| Virtual patches | appended | declarative rules, as in the configuration file |
| Weights | merged | `bot.* => 0.5` |

Some things can never be set by a policy, only in the configuration file: switching Guardian
`off`, storage, the secret, trusted proxies, the client IP header, callable rules, and anything
else not listed in `guardian policy set` (the CLI prints the full list). A policy can therefore
make Guardian stricter or more lenient within its range, but it cannot disable it or make it
trust a forged address.

Exceptions in a policy must name the signals they discard (no `*`) and be limited to a path,
inputs or client addresses. An exception for every signal is configuration-file only.

List entries, exceptions and virtual patches can expire (`30m`, `12h`, `7d`, `2w`, a date or a
timestamp). An expired entry lapses when the configuration is loaded, without anyone having to
remove it.

Every save is validated (every regex is compiled, every value is checked by Guardian's own
configuration validation) and gets a new revision. The last 100 revisions are kept, and any of
them can be restored; a rollback is a new revision. If the stored policy cannot be read or does
not validate, Guardian ignores it, logs the reason to PHP's error log and runs with the
configuration file alone.

The policy lives in `<storage>/policy/` (`document.php` with metadata, `active.php` as compiled,
`history/`). Set `management.policy` to `false` in the configuration file to ignore it entirely.

From the command line:

```sh
php bin/guardian policy show
php bin/guardian policy set mode monitor
php bin/guardian policy set thresholds.block 90
php bin/guardian policy deny ip 198.51.100.0/24 --expires=7d --note="scanner range"
php bin/guardian policy allow path '#^/webhooks/stripe$#'
php bin/guardian policy unlist deny.ips 198.51.100.0/24
php bin/guardian policy history
php bin/guardian policy rollback 3
php bin/guardian policy export > policy.json
php bin/guardian policy validate policy.json
php bin/guardian policy import policy.json
php bin/guardian policy clear
```

Changes take effect with the next request.

## Audit trail

Each installation keeps a hash chain in `<storage>/audit/audit.log.php`: bans and unbans, policy
changes and rollbacks, with the operating-system user who made them (`cli:alice`). Each entry
contains the hash of the one before it, so removing or changing an entry is detected by `guardian
audit verify` (exit code 2 when the chain is broken).

```sh
php bin/guardian audit --limit=100
php bin/guardian audit verify
```

A hash chain shows tampering; it cannot prevent it by someone with write access to the files.
Copy the trail elsewhere if you need that.

## Health checks

`guardian health` checks storage and disk space, the event log, PHP security support, the mode,
fail-open, trusted proxies and the managed policy, and reports the version and edition. Its exit
code is 2 when a check fails, so it fits monitoring systems as it is.

## JSON interface

With `--json`, these commands print exactly one line of JSON on standard output. Every non-ASCII
and control character in it is escaped, so attacker-controlled values from the event log cannot
reach a terminal or a parser unescaped. Errors go to standard error with exit code 1.

| Command | Output |
|---|---|
| `health --json` | Version, edition, platform, PHP, storage, counts and every check with its status |
| `report --json [--days=N]` | Totals per action, top categories, signals and clients, a timeline (hourly up to two days, daily beyond) |
| `report --html=- [--days=N]` | The self-contained HTML report on standard output (not JSON) |
| `events [--cursor=C] [--limit=N]` | New events after a cursor, and the next cursor. `--cursor=end` returns the current end of the log without events, `start` (or no cursor) reads from the oldest file. Poll it to follow the log live |
| `log --json [--limit=N] [--action=A] [--ip=IP] [--since=UNIX_TIME]` | The latest matching events |
| `clients [--banned] [--search=TEXT] [--limit=N]` | Tracked clients with score, counters, ban and categories, banned and most threatening first |
| `bans --json` | Active bans |
| `client IP --json` | One client's state (`known: false` if it is not tracked) |
| `check "METHOD /uri" --json [--header=…] [--body=…] [--ip=…]` | The decision for a simulated request, with signals and evidence |
| `policy show --json`, `policy history --json`, `policy schema` | The policy document (with the revision in force as `applied`), its revisions, and the settings and lists a policy may contain |
| `audit --json [--limit=N]`, `audit verify --json` | Audit entries; the result of the chain check |
| `config` | The configuration by layer (defaults, profile, file, effective), with the secret redacted |

`config validate FILE` loads a configuration file the way Guardian would, together with the
installation's managed policy, without activating it: use it before replacing the configuration.

## Release layout for updates and rollback

Guardian can run from any directory. To update and roll back without a gap, the desktop app (or a
deployment script of your own) uses this layout under the directory you installed Guardian to:

```
/opt/guardian/
  config/                       your configuration (stays where it is)
  var/                          default storage, if you use it (stays where it is)
  releases/
    1.0.0-20261210-1830/        one directory per version
      config -> ../../config
      var -> ../../var
    1.1.0-20270114-0905/
  current -> releases/1.1.0-20270114-0905
  guardian.php -> current/guardian.php
  bin -> current/bin
```

`auto_prepend_file` keeps pointing at `/opt/guardian/guardian.php`, and `php
/opt/guardian/bin/guardian` keeps working. PHP resolves the links, so each request runs entirely
from one release. An update unpacks the new release next to the others, links its `config` and
`var`, runs `selftest` and `config validate` with it, and only then switches `current` with an
atomic rename. A rollback switches `current` back. The previous releases are kept (the app keeps
the last five).

An existing installation in a plain directory is converted in place: its code is copied into a
first release, `current`, `guardian.php` and `bin` become links, and only then are the old code
directories removed. `config/` and `var/` are not moved. PHP may take up to
`realpath_cache_ttl` (two minutes by default) to notice a switch; both releases are complete in
the meantime.

Guardian installed with Composer is updated with Composer instead.
