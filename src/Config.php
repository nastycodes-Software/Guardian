<?php

declare(strict_types=1);

namespace Guardian;

use Guardian\Management\Policy\PolicyCompiler;
use Guardian\Management\Policy\PolicyStore;

/**
 * Immutable, validated configuration.
 *
 * User configuration is deep-merged over {@see Config::defaults()}. Lists (numerically
 * indexed arrays) are replaced, not merged, so a user can shrink a default list.
 *
 * A managed policy (written by `guardian policy` or the Guardian desktop app) is applied on top
 * of the configuration file when it is loaded with {@see Config::fromFile()}. Its settings
 * replace the file's, its list entries are added to the file's lists. A policy that cannot be
 * loaded is ignored, and the file's configuration stays in force.
 */
final class Config
{
    public const MODE_PROTECT = 'protect';
    public const MODE_MONITOR = 'monitor';
    public const MODE_OFF = 'off';

    /** @var array<string, mixed> */
    private array $data;

    /** @var array{revision: int, hash: string}|null the managed policy applied, if any */
    private ?array $policy = null;

    /** @param array<string, mixed> $overrides */
    public function __construct(array $overrides = [])
    {
        $this->data = self::merge(self::defaults(), $overrides);
        $this->validate();
    }

    /**
     * Load a configuration file, and the installation's managed policy unless $managed is false
     * or the file sets management.policy to false.
     */
    public static function fromFile(?string $file, bool $managed = true): self
    {
        if ($file === null || $file === '' || !is_file($file)) {
            $config = new self();
        } else {
            $loaded = (static function (string $__file) {
                return require $__file;
            })($file);
            if (!is_array($loaded)) {
                throw new \UnexpectedValueException("Guardian config file must return an array: {$file}");
            }
            $config = new self($loaded);
        }

        return $managed && $config->bool('management.policy') ? $config->withManagedPolicy() : $config;
    }

    /**
     * Apply the managed policy from the storage directory, if there is one. Never throws: a
     * missing, unreadable or invalid policy leaves this configuration as it is.
     */
    public function withManagedPolicy(?int $now = null): self
    {
        try {
            $compiled = PolicyStore::loadCompiled(PolicyStore::forConfig($this)->activeFile());

            return $compiled === null ? $this : $this->withPolicy($compiled, $now);
        } catch (\Throwable $e) {
            error_log('[guardian] managed policy ignored: ' . $e->getMessage());

            return $this;
        }
    }

    /**
     * Return a copy with a compiled policy overlay applied (see {@see PolicyCompiler}).
     * $includeExpiring validates temporary entries regardless of their expiry.
     *
     * @param array<string, mixed> $compiled
     */
    public function withPolicy(array $compiled, ?int $now = null, bool $includeExpiring = false): self
    {
        if ($includeExpiring) {
            foreach ((array) ($compiled['expiring'] ?? []) as $i => $e) {
                $compiled['expiring'][$i]['expires'] = PHP_INT_MAX;
            }
        }
        $copy = clone $this;
        $copy->data = PolicyCompiler::apply($this->data, $compiled, $now ?? time());
        $copy->validate();
        $copy->policy = ['revision' => (int) ($compiled['revision'] ?? 0), 'hash' => (string) ($compiled['hash'] ?? '')];

        return $copy;
    }

    /** @return array{revision: int, hash: string}|null the managed policy in force */
    public function policy(): ?array
    {
        return $this->policy;
    }

    /**
     * Read a value by dot path, e.g. get('rate_limit.max').
     */
    public function get(string $path, mixed $default = null): mixed
    {
        $node = $this->data;
        foreach (explode('.', $path) as $segment) {
            if (!is_array($node) || !array_key_exists($segment, $node)) {
                return $default;
            }
            $node = $node[$segment];
        }

        return $node;
    }

    public function int(string $path): int
    {
        return (int) $this->get($path, 0);
    }

    public function float(string $path): float
    {
        return (float) $this->get($path, 0.0);
    }

    public function bool(string $path): bool
    {
        return (bool) $this->get($path, false);
    }

    /** @return list<mixed> */
    public function list(string $path): array
    {
        $value = $this->get($path, []);

        return is_array($value) ? array_values($value) : [];
    }

    public function mode(): string
    {
        return (string) $this->data['mode'];
    }

    /** @return array<string, mixed> */
    public function all(): array
    {
        return $this->data;
    }

    /**
     * Return a copy with additional overrides applied (used by tests and the CLI).
     *
     * @param array<string, mixed> $overrides
     */
    public function with(array $overrides): self
    {
        $copy = clone $this;
        $copy->data = self::merge($this->data, $overrides);
        $copy->validate();

        return $copy;
    }

    /**
     * Secure, low-false-positive defaults. Every key is documented in docs/configuration.md.
     *
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            // protect: enforce decisions. monitor: log what would happen, never interfere. off: do nothing.
            'mode' => self::MODE_PROTECT,

            // If Guardian itself throws, let the request through (true) or answer 503 (false).
            'fail_open' => true,

            // Where state, bans, logs and the generated secret live. null = <guardian>/var
            'storage' => [
                'driver' => 'auto',        // auto (sqlite if pdo_sqlite, else file) | sqlite | file | apcu | memory
                'path' => null,
                'gc_probability' => 0.001, // chance per request to purge expired state files
            ],

            // HMAC key for challenge tokens and clearance cookies. null = generated once into storage.
            'secret' => null,

            // Client address resolution. Forwarding headers are ONLY honoured from these peers.
            'trusted_proxies' => [],
            'client_ip_header' => 'X-Forwarded-For',
            // IPv6 clients are tracked per network prefix (attackers rotate addresses inside a /64).
            'ipv6_prefix' => 64,

            'allow' => [
                'ips' => [],         // IPs / CIDRs that bypass Guardian completely
                'paths' => [],       // regexes on the request path that bypass Guardian (e.g. health checks)
                'user_agents' => [], // regexes; use with care, user agents are trivially spoofed
            ],
            'deny' => [
                'ips' => [],
                'paths' => [],
                'user_agents' => [],
            ],

            'thresholds' => [
                'block' => 70,      // request anomaly score at which a single request is refused
                'challenge' => 60,  // client threat score at which browsers must solve a proof-of-work
                'ban' => 150,       // client threat score at which the client is temporarily banned
            ],

            'reputation' => [
                'half_life' => 900,         // seconds for a client's threat score to halve
                'ban_duration' => 600,      // first ban, doubled per repeat offence
                'ban_max_duration' => 86400,
                'strike_reset' => 86400,    // repeat-offence memory
                'multi_vector_categories' => 3,
                'multi_vector_bonus' => 50,
                'state_ttl' => 86400,
            ],

            'rate_limit' => [
                'enabled' => true,
                'window' => 60,
                'max' => 300,       // requests per window per client handled by PHP (static files usually are not)
                'penalty' => 5,     // threat score added per throttled request
                'login' => [
                    'paths' => [
                        '#^/wp-login\.php$#i',
                        '#^/xmlrpc\.php$#i',
                        '#/(?:user/)?(?:log-?in|sign-?in|auth(?:enticate)?)/?$#i',
                        '#^/administrator/?(?:index\.php)?$#i',
                    ],
                    'window' => 300,
                    'max' => 10,    // POSTs per window per client to login endpoints
                    'penalty' => 10,
                ],
            ],

            'behavior' => [
                'not_found_threshold' => 20, // 404s tolerated per half-life before scoring starts
                'not_found_half_life' => 300,
                'not_found_penalty' => 8,
                'auth_failure_threshold' => 5,
                'auth_failure_half_life' => 900,
                'auth_failure_penalty' => 15,
                'error_penalty' => 10,       // 5xx responses caused by requests that carried attack signals
            ],

            'challenge' => [
                'enabled' => true,
                'difficulty' => 16,       // leading zero bits; ~65k SHA-256 evaluations, well under a second
                'max_difficulty' => 20,
                'token_ttl' => 300,
                'clearance_ttl' => 3600,
                'cookie' => '__guardian_clearance',
                'verify_crawlers' => true, // forward-confirmed reverse DNS for clients claiming to be search engines
            ],

            'inspect' => [
                'query' => true,
                'body' => true,
                'cookies' => true,
                'path' => true,
                'files' => true,
                'keys' => true,
                'headers' => ['user-agent', 'referer', 'x-forwarded-for', 'x-forwarded-host', 'x-real-ip', 'origin', 'x-api-version', 'accept-language'],
                'max_inputs' => 1000,
                'max_value_length' => 65536,   // longer values are inspected in overlapping windows of this size
                'max_scan_bytes' => 1048576,   // per request, for those windows; beyond it the request scores
                'max_body_bytes' => 1048576,
                'max_json_depth' => 32,
            ],

            'detectors' => [
                'sqli' => true,
                'xss' => true,
                'traversal' => true,
                'command' => true,
                'code' => true,
                'ssrf' => true,
                'crlf' => true,
                'nosql' => true,
                'upload' => true,
                'protocol' => true,
                'recon' => true,
                'bot' => true,
            ],

            'protocol' => [
                'allowed_methods' => ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
                'max_uri_length' => 4096,
                'expected_hosts' => [], // when set, requests for other Host headers score
            ],

            'recon' => [
                'extra_paths' => [],  // regex => score
                'ignore_paths' => [], // regexes of probe-like paths that actually exist on this site
            ],

            // Multiply the score of matching signal ids (glob syntax), e.g. ['bot.*' => 0.5, 'sqli.statement' => 0].
            'weights' => [],

            // False-positive escape hatch. Each entry: path (regex, optional), inputs (globs, optional),
            // signals (globs, optional), methods (optional). Matching signals are discarded.
            'exceptions' => [],

            // Declarative virtual patches. See docs/rules.md.
            'rules' => [],

            'response' => [
                'block_status' => 403,
                'show_incident_id' => true,
                'block_template' => null,     // path to a PHP/HTML template, receives $incident
                'contact' => null,            // shown on block pages
            ],

            'headers' => [
                'enabled' => true,
                'remove' => ['X-Powered-By'],
                'set' => [
                    'X-Content-Type-Options' => 'nosniff',
                    'X-Frame-Options' => 'SAMEORIGIN',
                    'Referrer-Policy' => 'strict-origin-when-cross-origin',
                ],
                'hsts' => false, // e.g. 'max-age=31536000; includeSubDomains' — only sent over HTTPS
                'session_hardening' => true,
            ],

            'log' => [
                'enabled' => true,
                'path' => null,           // null = <storage>/log
                'level' => 'signal',      // action: only enforced decisions. signal: also suspicious-but-allowed.
                'retention_days' => 14,
                'php_error_log' => false, // mirror enforced decisions to error_log()
            ],

            // Managed policy (see docs/management.md).
            'management' => [
                'policy' => true,      // apply the managed policy written by `guardian policy` or the desktop app
                'policy_dir' => null,  // null = <storage>/policy
            ],
        ];
    }

    private function validate(): void
    {
        if (!in_array($this->data['mode'], [self::MODE_PROTECT, self::MODE_MONITOR, self::MODE_OFF], true)) {
            throw new \InvalidArgumentException("Guardian: invalid mode '{$this->data['mode']}'");
        }
        foreach (['block', 'challenge', 'ban'] as $t) {
            if (!is_numeric($this->data['thresholds'][$t] ?? null) || $this->data['thresholds'][$t] <= 0) {
                throw new \InvalidArgumentException("Guardian: thresholds.{$t} must be a positive number");
            }
        }
        $d = (int) $this->data['challenge']['difficulty'];
        if ($d < 1 || $d > 32) {
            throw new \InvalidArgumentException('Guardian: challenge.difficulty must be between 1 and 32');
        }
        if (!in_array($this->data['storage']['driver'], ['auto', 'file', 'sqlite', 'apcu', 'memory'], true)) {
            throw new \InvalidArgumentException("Guardian: unknown storage driver '{$this->data['storage']['driver']}'");
        }
        // A broken regex must fail loudly at load time: at runtime preg_match() would just return
        // false and the allow/deny entry, exception or virtual patch would silently never apply.
        $regexes = [];
        foreach (['allow', 'deny'] as $list) {
            foreach (['paths', 'user_agents'] as $kind) {
                foreach ((array) $this->data[$list][$kind] as $regex) {
                    $regexes[] = ["{$list}.{$kind}", $regex];
                }
            }
        }
        foreach ((array) ($this->data['rate_limit']['login']['paths'] ?? []) as $regex) {
            $regexes[] = ['rate_limit.login.paths', $regex];
        }
        foreach ((array) ($this->data['recon']['ignore_paths'] ?? []) as $regex) {
            $regexes[] = ['recon.ignore_paths', $regex];
        }
        foreach (array_keys((array) ($this->data['recon']['extra_paths'] ?? [])) as $regex) {
            $regexes[] = ['recon.extra_paths', $regex];
        }
        foreach ((array) $this->data['exceptions'] as $i => $ex) {
            if (is_array($ex) && isset($ex['path'])) {
                $regexes[] = ["exceptions[{$i}].path", $ex['path']];
            }
        }
        foreach ((array) $this->data['rules'] as $i => $rule) {
            if (!is_array($rule)) {
                continue;
            }
            foreach (['path', 'match'] as $field) {
                if (isset($rule[$field])) {
                    $regexes[] = ["rules[{$i}].{$field}", $rule[$field]];
                }
            }
            foreach ((array) ($rule['header'] ?? []) as $name => $regex) {
                $regexes[] = ["rules[{$i}].header.{$name}", $regex];
            }
        }
        foreach ($regexes as [$where, $regex]) {
            if (!is_string($regex) || @preg_match($regex, '') === false) {
                throw new \InvalidArgumentException("Guardian: invalid regex in {$where}: " . (is_string($regex) ? $regex : get_debug_type($regex)));
            }
        }
    }

    /**
     * @param array<mixed> $base
     * @param array<mixed> $override
     * @return array<mixed>
     */
    private static function merge(array $base, array $override): array
    {
        foreach ($override as $key => $value) {
            if (is_array($value) && isset($base[$key]) && is_array($base[$key])
                && !array_is_list($value) && !array_is_list($base[$key])) {
                $base[$key] = self::merge($base[$key], $value);
            } else {
                $base[$key] = $value;
            }
        }

        return $base;
    }
}
