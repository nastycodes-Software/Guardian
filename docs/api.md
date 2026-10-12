# Application API

Guardian works without any code changes. The calls below are optional. They give Guardian
knowledge that only your application has. All of them are static, safe to call when Guardian is
not active (they then do nothing), and they never throw.

## Reporting events

```php
use Guardian\Guardian;

// In your login handler, after a failed password check:
Guardian::reportFailedLogin();          // or reportFailedLogin($ip)
```

Repeated failures from one client, beyond `behavior.auth_failure_threshold`, add threat until
the client is banned. This also catches credential stuffing that is spread across many
usernames. Without this call, Guardian infers failures from 401/403 responses to POSTs on
`rate_limit.login.paths`. The explicit call works for any status code and any URL, for example
for logins that answer 200 with an error message.

```php
// Anything your application knows is suspicious:
Guardian::reportSuspicious('Honeypot form field filled', 70);
Guardian::reportSuspicious('CSRF token mismatch', 20);
Guardian::reportSuspicious('Invalid coupon code brute force', 15);
```

The score is added to the client's threat score (see `thresholds`). It affects the client's
**next** requests: challenge, then ban. The current request continues normally.

```php
// What did Guardian decide for this request?
$decision = Guardian::currentDecision();   // ?Guardian\Decision\Decision
if ($decision !== null && $decision->signals !== []) {
    // e.g. require re-authentication for sensitive actions from flagged clients
}
```

`Decision` exposes `action` (`Guardian\Decision\Action`: `allow`, `challenge`, `throttle`,
`block`, `ban`), `reason`, `signals` (a list of `Guardian\Detection\Signal`), `requestScore`,
`clientScore`, `incident`, `enforced` (false in monitor mode), `retryAfter` and `toArray()`.

## Embedding Guardian yourself

`guardian.php` calls `Guardian::protect()`. That reads the configuration, evaluates the current
request from PHP's globals, sends Guardian's own response and exits if needed, and otherwise
installs header hardening and the response observer. You can call it yourself with a config
path, an array or a `Config` object:

```php
require '/opt/guardian/src/autoload.php';            // or Composer's autoloader
\Guardian\Guardian::protect(['mode' => 'monitor']);  // overrides on top of the defaults
```

## Framework adapters

For frameworks that own the request/response cycle (PSR-15 middleware, Laravel, Symfony), use
the instance API instead of globals:

```php
use Guardian\Config;
use Guardian\Guardian;
use Guardian\Http\Request;

$guardian = Guardian::create(Config::fromFile('/opt/guardian/config/guardian.php'));

// 1. Translate the framework request.
$request = Request::create(
    $method,                  // 'POST'
    $uriWithQuery,            // '/path?x=1'
    $headers,                 // ['Content-Type' => '...', ...]
    $parsedBodyOrRawString,   // array for form/JSON input, or the raw body string
    $cookies,                 // ['name' => 'value']
    $clientIp,                // the real client IP: create() does not apply trusted_proxies,
                              // so use the framework's proxy-aware client IP here
    $guardian->config(),
    $isHttps,
);

// 2. Let Guardian answer, or pass on to the application.
$response = $guardian->handle($request);   // ?Guardian\Http\Response
if ($response !== null) {
    // Convert to the framework's response: $response->status, ->headers, ->body
    return $toFrameworkResponse($response);
}
$appResponse = $next($request);

// 3. Report the status so 404 sweeps, login failures and 5xx responses are correlated.
$guardian->observe($request, $appResponse->getStatusCode());
return $appResponse;
```

This sequence is covered by `tests/Unit/KernelTest.php`. The project ships no
framework-specific adapter packages. The snippet above shows the integration points; mapping
the framework's request and response objects is up to the adapter.

`handle()` also answers the challenge page's proof-of-work POST (header
`X-Guardian-Solution`) itself. Make sure the adapter runs before CSRF middleware, or that it
exempts requests carrying this header.

## Administrative API

`$guardian->engine()` gives access to `ban($ip, $seconds, $reason)`, `unban($ip)`,
`clientState($ip)`, `process($request)` (evaluation without the HTTP layer), and
`reportIncident()` / `reportAuthFailure()` for a specific IP. The CLI is built on these
methods.
