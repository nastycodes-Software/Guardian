# Rules, exceptions and tuning

Guardian gives you four tools to adapt it to a site, from coarse to precise:

| Tool | Use it for |
|---|---|
| `allow` / `deny` lists | Whole clients or paths that should bypass Guardian or always be refused. |
| `detectors` | Turning a whole detector family off. Rarely the right tool. |
| `weights` | Making a signal count more or less **everywhere**. |
| `exceptions` | Ignoring specific signals for specific paths, inputs, methods or IPs. **This is the usual false-positive fix.** |
| `rules` | Adding your own detections and virtual patches. |

## Finding what to tune

Every decision lists its signals with **id** and **location**:

```
$ php bin/guardian check "POST /admin/posts/12" --header="Content-Type: application/x-www-form-urlencoded" --body="content=<iframe src=https://youtube.com/embed/x></iframe>"
Decision      : BLOCK
...
Signals:
  80.0  xss.tag      Potentially executable <iframe> element
        at body:content: <iframe src=https://youtube.com/embed/x></iframe>
```

The same information is in the event log (`php bin/guardian log`), under the incident id shown
to the user.

### Signal ids

Ids have the form `category.name`. The categories are `sqli`, `xss`, `traversal`, `command`,
`code`, `ssrf`, `xxe`, `crlf`, `nosql`, `upload` (attack categories, which count towards
multi-vector correlation), as well as `evasion`, `protocol`, `recon`, `scanner`, `bot`,
`behavior`, `policy` and `rule`. Examples: `sqli.union`, `sqli.tautology`, `xss.event_handler`,
`traversal.dotdot`, `ssrf.metadata`, `code.php_object_injection`, `recon.sensitive_path`,
`bot.http_library`.

### Input locations

| Location | Meaning |
|---|---|
| `path` | The decoded request path |
| `query:id`, `query:user[name]` | Query parameters, using PHP's array syntax |
| `body:content`, `body:user.name`, `body:tags[1]` | Form fields (PHP syntax) and JSON values (dotted paths, `[n]` for list items) |
| `body` | A raw body that is neither form nor JSON |
| `cookie:sid` | Cookies |
| `header:user-agent` | Inspected headers (lowercase) |
| `file:avatar` | Upload file names |
| `query:$where#key` | A parameter **name** (`#key`) |
| `request` | Request-level signals |

Patterns use globs: `*` matches anything and `?` matches one character. Matching is
case-insensitive. Brackets are literal, so `query:user[name]` means exactly that.

## Exceptions

An exception discards matching signals before scoring. All conditions you give must match:

```php
'exceptions' => [
    // The CMS editor posts HTML and code samples, but only admins from the office use it.
    [
        'path'    => '#^/admin/posts/#',         // regex on the decoded path
        'methods' => ['POST'],
        'ips'     => ['203.0.113.0/24'],
        'inputs'  => ['body:content', 'body:excerpt'],
        'signals' => ['xss.*', 'sqli.statement', 'command.*'],
    ],
    // Webhook targets are internal by design.
    ['path' => '#^/api/webhooks$#', 'inputs' => ['body:url'], 'signals' => ['ssrf.*']],
    // A search field that receives SQL tutorials' titles.
    ['path' => '#^/search$#', 'inputs' => ['query:q'], 'signals' => ['sqli.statement']],
],
```

Keep exceptions **narrow**. Name the path, the inputs and the signal groups. An exception
without `inputs` and `signals` silences everything on that path.

An exception's `path` must match both the client's spelling of the path and the normalized path
the web server routes (dot segments resolved, repeated slashes folded). A request for
`/admin/posts/../../search` therefore does not inherit the exceptions of `/admin/posts/`.

## Weights

```php
'weights' => [
    'bot.*'            => 0.5,  // halve all bot heuristics
    'recon.sensitive_path' => 1.5,
    'protocol.unexpected_host' => 0, // 0 removes the signal entirely
],
```

When several patterns match, the last one wins.

## Custom rules (virtual patches)

### Declarative

```php
'rules' => [
    // Admin area only from the office network.
    ['id' => 'admin-office-only', 'path' => '#^/admin#', 'not_ip' => ['203.0.113.0/24'],
     'score' => 100, 'message' => 'Admin area accessed from outside the office'],

    // Virtual patch for a vulnerable export endpoint until the fix is deployed.
    ['id' => 'patch-export-traversal', 'path' => '#^/export$#', 'methods' => ['GET'],
     'input' => 'query:file', 'match' => '/[\/\\\\]|\.\./', 'score' => 100,
     'category' => 'traversal', 'message' => 'Path in export file parameter'],

    // Flag (but do not block) a debug parameter.
    ['id' => 'debug-param', 'input' => 'query:debug', 'score' => 40],

    // Trap path: anyone requesting it is a scanner.
    ['id' => 'trap', 'path' => '#^/old-admin-backup\.zip$#', 'score' => 120],
],
```

| Key | Meaning |
|---|---|
| `id` | Signal id becomes `rule.<id>` |
| `path` | Regex on the decoded path. Matches if the client's spelling or the normalized path (`//admin`, `/x/../admin` → `/admin`) matches. |
| `methods` | HTTP methods |
| `ip` / `not_ip` | The client is in / not in these IPs or CIDRs |
| `header` | `['header-name' => '/regex/']`. All must match. |
| `input` | Glob on input locations. Without `match`, the rule fires if such an input exists. |
| `match` | Regex on input values (all inputs, or only those selected by `input`) |
| `score` | Default 100. ≥ `thresholds.block` blocks the request. Lower values only add threat. |
| `category` | Default `custom`. Use an attack category to take part in multi-vector correlation. |
| `message` | Shown in logs and the CLI |

A rule fires when **all** of its conditions match.

### Callable

For logic that does not fit the declarative form, use any callable that receives the
`Guardian\Http\Request` and returns a `Guardian\Detection\Signal`, a list of them, or `null`:

```php
use Guardian\Detection\Signal;
use Guardian\Http\Request;

'rules' => [
    static function (Request $r): ?Signal {
        if ($r->method === 'POST' && $r->path === '/checkout' && $r->header('origin') !== 'https://shop.example') {
            return new Signal('rule.checkout_origin', 'custom', 80, 'Cross-origin checkout POST');
        }
        return null;
    },
],
```

Callables run on every request that is not allow-listed. Keep them fast and side-effect free.

### Trap paths for scanners

`recon.extra_paths` (`regex => score`) is a lighter way to mark paths that only scanners
request. Those paths then also count towards recon-then-attack correlation.

## Verifying a change

```sh
php bin/guardian check "POST /admin/posts/12" --ip=203.0.113.10 --header="Content-Type: application/x-www-form-urlencoded" --body="content=..."
php bin/guardian selftest
```

`check` evaluates a request against the current configuration with a fresh client, without
touching stored state.
