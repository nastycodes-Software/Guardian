# Installation

## 1. Put Guardian on the server

Copy or clone the Guardian directory anywhere the PHP user can read it, preferably **outside**
the web root, for example `/opt/guardian`. Guardian has no runtime dependencies, so you do not
need Composer on the server. As a Composer package (`nastycodes/guardian`) it autoloads under the
`Guardian\` namespace.

## 2. Create the configuration and storage

```sh
php /opt/guardian/bin/guardian install --mode=monitor --storage=/var/lib/guardian
```

This does the following:

- Creates `config/guardian.php` from `config/guardian.dist.php`. An existing config is never
  overwritten.
- Creates the storage directory. It holds client state, bans, logs and a generated HMAC secret.
  The directory needs to be writable by the **web server's PHP user**, not by your shell user:
  `chown www-data /var/lib/guardian` or the equivalent.
- Prints the exact line that enables Guardian for your SAPI.

Guardian looks for its configuration in the `GUARDIAN_CONFIG` environment variable first, then in
`config/guardian.php`. Without either it runs with the built-in defaults.

With `--webroot=DIR`, the installer warns you if the storage path is inside the web root. If you
add `--write-user-ini`, it appends `auto_prepend_file` to `DIR/.user.ini`. It does this only if
that file does not already set one.

If storage has to live in the web root (shared hosting), Guardian protects it anyway in three
ways. It writes deny files for Apache (`.htaccess`) and IIS (`web.config`), plus an
`index.html`. All state and log files end in `.php` and start with `<?php exit; ?>`, so a direct
request returns nothing. The SQLite file name is derived from the secret, so it cannot be
guessed.

## 3. Enable it

Choose **one** of these.

| Environment | Setting |
|---|---|
| php.ini or a PHP-FPM pool | `auto_prepend_file = "/opt/guardian/guardian.php"` (pool: `php_admin_value[auto_prepend_file] = …`) |
| Shared hosting / CGI / FPM per directory | `.user.ini` in the web root: `auto_prepend_file = "/opt/guardian/guardian.php"` |
| Apache mod_php | `php_value auto_prepend_file "/opt/guardian/guardian.php"` in the vhost or `.htaccess` |
| No server access | `require '/opt/guardian/guardian.php';` as the first line of `index.php` |

`auto_prepend_file` is the recommended method. It covers every PHP entry point, including forgotten
scripts, and it runs before any application code. If an `auto_prepend_file` already exists,
`require` Guardian at its top.

`.user.ini` changes take up to `user_ini.cache_ttl` (5 minutes by default) to apply.
`php.ini` and pool changes need an FPM reload.

Guardian does nothing on the CLI. Your cron jobs and console commands are not affected.

## 4. Behind a proxy, load balancer or CDN

Without configuration, Guardian uses `REMOTE_ADDR`. If your site runs behind a reverse proxy,
every client would then appear as the proxy, and one attacker could get the proxy banned. List
your proxies:

```php
'trusted_proxies' => ['10.0.0.0/8', '192.0.2.10'],
'client_ip_header' => 'X-Forwarded-For', // or e.g. 'CF-Connecting-IP', 'X-Real-IP'
```

If the configured header is missing, Guardian falls back to `X-Forwarded-For` and then to the
RFC 7239 `Forwarded` header.

Forwarding headers are honoured **only** when the direct peer is a trusted proxy. The
`X-Forwarded-For` chain is walked from the right, and trusted hops are skipped, so a client
cannot spoof its address by sending the header itself.

## 5. Verify

```sh
php /opt/guardian/bin/guardian selftest
php /opt/guardian/bin/guardian status
curl -i "https://your-site.example/?id=1%27%20OR%20%271%27=%271"
```

`selftest` checks the PHP version, extensions, storage writability, the secret, the store and the
detection engine against known attacks and known-benign inputs. In protect mode the `curl` call
returns `403` with an incident id, and `php bin/guardian log` shows the event.

## 6. Roll out

1. Run in `monitor` mode for a few days. Guardian then logs every decision it *would* make
   (`"enforced": false`) and never interferes.
2. Review `php bin/guardian report` and `php bin/guardian log --action=block`. For each false
   positive, find the signal id and input location in the log, then add a narrow exception (see
   [rules.md](rules.md)). Use `php bin/guardian check "POST /path" --body=...` to confirm the
   fix.
3. Set `'mode' => 'protect'`.
4. Optionally call `Guardian::reportFailedLogin()` from your login handler (see
   [api.md](api.md)). Without it, Guardian infers failed logins from 401/403 responses on login
   paths.

## Uninstall

Remove the `auto_prepend_file` line or the `require`, then delete the Guardian and storage
directories. Guardian changes nothing else on your system.
