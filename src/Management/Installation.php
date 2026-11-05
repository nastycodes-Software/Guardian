<?php

declare(strict_types=1);

namespace Guardian\Management;

use Guardian\Analysis\Analyzer;
use Guardian\Behavior\ClientTracker;
use Guardian\Config;
use Guardian\Decision\Decision;
use Guardian\Engine;
use Guardian\Guardian;
use Guardian\Http\IpUtils;
use Guardian\Http\Request;
use Guardian\Management\Audit\AuditTrail;
use Guardian\Management\Policy\PolicyCompiler;
use Guardian\Management\Policy\PolicyDocument;
use Guardian\Management\Policy\PolicyStore;
use Guardian\Storage\MemoryStore;
use Guardian\Storage\StoreFactory;

/**
 * One Guardian installation as seen by its administrators: its configuration, state, event
 * log, managed policy and audit trail. Every CLI command (and so the desktop app, which runs
 * them over SSH) administers an installation through this class, so every path records the
 * same audit entries and applies the same validation.
 *
 * Nothing here runs on Guardian's request path.
 */
final class Installation
{
    private ?Guardian $guardian = null;
    private ?Config $config = null;
    private ?Config $base = null;

    public function __construct(private readonly ?string $configFile)
    {
    }

    public function configFile(): ?string
    {
        return $this->configFile;
    }

    /** The configuration in force: the file plus the managed policy. */
    public function config(): Config
    {
        return $this->config ??= Config::fromFile($this->configFile);
    }

    /** The configuration without the managed policy: what a policy is applied to. */
    public function baseConfig(): Config
    {
        return $this->base ??= Config::fromFile($this->configFile, false);
    }

    public function guardian(): Guardian
    {
        return $this->guardian ??= Guardian::create($this->config());
    }

    public function engine(): Engine
    {
        return $this->guardian()->engine();
    }

    public function storagePath(): string
    {
        return StoreFactory::storagePath($this->baseConfig());
    }

    public function policies(): PolicyStore
    {
        return PolicyStore::forConfig($this->baseConfig());
    }

    public function audit(): AuditTrail
    {
        return AuditTrail::forConfig($this->baseConfig());
    }

    public function eventDir(): string
    {
        return $this->guardian()->eventLog()->dir();
    }

    /** Forget cached configuration after a policy change. */
    public function refresh(): void
    {
        $this->guardian = null;
        $this->config = null;
        $this->base = null;
    }

    // ------------------------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------------------------

    /**
     * @param array<mixed> $document
     * @return array<string, mixed> the saved document
     */
    public function savePolicy(array $document, string $actor, ?int $expectedRevision = null, string $via = 'local'): array
    {
        $before = $this->policies()->document();
        $saved = $this->policies()->save($document, $this->baseConfig(), $actor, $expectedRevision);
        $this->audit()->record($actor, 'policy.save', 'revision ' . $saved['revision'], [
            'revision' => $saved['revision'],
            'hash' => PolicyCompiler::hash($saved),
            'comment' => $saved['comment'],
            'via' => $via,
            'changes' => self::policyChanges($before, $saved),
        ]);
        $this->refresh();

        return $saved;
    }

    /** @return array<string, mixed> */
    public function rollbackPolicy(int $revision, string $actor): array
    {
        $saved = $this->policies()->rollback($revision, $this->baseConfig(), $actor);
        $this->audit()->record($actor, 'policy.rollback', 'revision ' . $revision, ['revision' => $saved['revision'], 'restored' => $revision, 'hash' => PolicyCompiler::hash($saved)]);
        $this->refresh();

        return $saved;
    }

    /**
     * A compact description of what changed between two policy documents, for the audit trail.
     *
     * @param array<string, mixed> $before
     * @param array<string, mixed> $after
     * @return list<string>
     */
    public static function policyChanges(array $before, array $after): array
    {
        $out = [];
        $b = (array) ($before['settings'] ?? []);
        $a = (array) ($after['settings'] ?? []);
        foreach (array_unique(array_merge(array_keys($b), array_keys($a))) as $k) {
            $old = $b[$k] ?? null;
            $new = $a[$k] ?? null;
            if ($old !== $new) {
                $out[] = $k . ': ' . self::show($old) . ' → ' . self::show($new);
            }
        }
        foreach (PolicyDocument::LISTS as $name => $kind) {
            $old = array_column((array) ($before['lists'][$name] ?? []), 'value');
            $new = array_column((array) ($after['lists'][$name] ?? []), 'value');
            foreach (array_diff($new, $old) as $v) {
                $out[] = "{$name} + {$v}";
            }
            foreach (array_diff($old, $new) as $v) {
                $out[] = "{$name} - {$v}";
            }
        }
        foreach (['exceptions' => 'exception', 'rules' => 'virtual patch'] as $kind => $label) {
            $old = [];
            foreach ((array) ($before[$kind] ?? []) as $e) {
                $old[(string) ($e['id'] ?? '')] = $e;
            }
            $new = [];
            foreach ((array) ($after[$kind] ?? []) as $e) {
                $new[(string) ($e['id'] ?? '')] = $e;
            }
            foreach ($new as $id => $e) {
                if (!isset($old[$id])) {
                    $out[] = "{$label} {$id} added";
                } elseif (array_diff_key($e, ['created_at' => 1, 'created_by' => 1]) != array_diff_key($old[$id], ['created_at' => 1, 'created_by' => 1])) {
                    $out[] = "{$label} {$id} changed" . (($e['enabled'] ?? true) !== ($old[$id]['enabled'] ?? true) ? (($e['enabled'] ?? true) ? ' (enabled)' : ' (disabled)') : '');
                }
            }
            foreach (array_diff_key($old, $new) as $id => $e) {
                $out[] = "{$label} {$id} removed";
            }
        }
        $bw = (array) ($before['weights'] ?? []);
        $aw = (array) ($after['weights'] ?? []);
        foreach (array_unique(array_merge(array_keys($bw), array_keys($aw))) as $k) {
            if (($bw[$k] ?? null) !== ($aw[$k] ?? null)) {
                $out[] = "weight {$k}: " . self::show($bw[$k] ?? null) . ' → ' . self::show($aw[$k] ?? null);
            }
        }

        return array_slice($out, 0, 200);
    }

    private static function show(mixed $v): string
    {
        return match (true) {
            $v === null => '(file)',
            is_bool($v) => $v ? 'on' : 'off',
            default => (string) (is_scalar($v) ? $v : json_encode($v)),
        };
    }

    // ------------------------------------------------------------------------------------
    // Clients and bans
    // ------------------------------------------------------------------------------------

    /**
     * Tracked clients, most threatening first.
     *
     * @return list<array<string, mixed>>
     */
    public function clients(bool $bannedOnly = false, int $limit = 500, ?string $search = null): array
    {
        $now = microtime(true);
        $tracker = new ClientTracker($this->config());
        $out = [];
        foreach ($this->engine()->store()->scan('c:') as $key => $state) {
            $banned = ClientTracker::isBanned($state, $now);
            if ($bannedOnly && !$banned) {
                continue;
            }
            $ip = (string) ($state['ip'] ?? substr((string) $key, 2));
            if ($search !== null && $search !== '' && !str_contains($ip, $search) && !str_contains((string) $key, $search)) {
                continue;
            }
            $tracker->decay($state, $now);
            $out[] = self::clientSummary(substr((string) $key, 2), $state, $now);
        }
        usort($out, static fn ($a, $b) => [$b['banned'], $b['score']] <=> [$a['banned'], $a['score']]);

        return array_slice($out, 0, $limit);
    }

    /** @return array<string, mixed>|null */
    public function client(string $ip): ?array
    {
        $state = $this->engine()->clientState($ip);

        return $state === null ? null : self::clientSummary(str_contains($ip, '/') ? $ip : $this->engine()->clientKey($ip), $state, microtime(true));
    }

    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    private static function clientSummary(string $key, array $state, float $now): array
    {
        $banned = ClientTracker::isBanned($state, $now);

        return [
            'client' => $key,
            'ip' => (string) ($state['ip'] ?? $key),
            'score' => round((float) ($state['rep'] ?? 0), 1),
            'banned' => $banned,
            'ban_until' => $banned ? (int) $state['ban'] : null,
            'ban_reason' => $banned ? (string) ($state['banReason'] ?? '') : null,
            'strikes' => (int) ($state['strikes'] ?? 0),
            'requests' => (int) ($state['n'] ?? 0),
            'blocked' => (int) ($state['blocked'] ?? 0),
            'solved' => (int) ($state['solved'] ?? 0),
            'not_found' => round((float) ($state['nf'] ?? 0), 1),
            'auth_failures' => round((float) ($state['af'] ?? 0), 1),
            'categories' => array_keys((array) ($state['cats'] ?? [])),
            'first_seen' => isset($state['first']) ? (int) $state['first'] : null,
            'last_seen' => isset($state['last']) ? (int) $state['last'] : null,
            'user_agent' => (string) ($state['ua'] ?? ''),
        ];
    }

    public function ban(string $ip, int $seconds, string $reason, string $actor): void
    {
        if (!IpUtils::isValid($ip)) {
            throw new \InvalidArgumentException('Not a valid IP address: ' . $ip);
        }
        $seconds = max(1, min($seconds, 31536000));
        $this->engine()->ban($ip, $seconds, $reason);
        $this->audit()->record($actor, 'client.ban', $ip, ['seconds' => $seconds, 'reason' => $reason]);
    }

    public function unban(string $ip, string $actor): bool
    {
        if (!IpUtils::isValid($ip) && !preg_match('#^[0-9a-f:.]+/\d{1,3}$#i', $ip)) {
            throw new \InvalidArgumentException('Not a valid IP address or client key: ' . $ip);
        }
        $found = $this->engine()->unban($ip);
        $this->audit()->record($actor, 'client.unban', $ip, ['found' => $found]);

        return $found;
    }

    // ------------------------------------------------------------------------------------
    // Simulation and configuration view
    // ------------------------------------------------------------------------------------

    /**
     * Evaluate a request against this installation's configuration with a candidate policy,
     * for a fresh client, without touching stored state.
     *
     * @param array<string, mixed>|null $compiled a compiled policy, null for the one in force
     * @param array{method?: string, uri?: string, headers?: array<string, string>, body?: string, ip?: string} $spec
     * @return array{decision: Decision, inputs: int, duration_ms: float}
     */
    public function simulate(?array $compiled, array $spec): array
    {
        $config = $compiled === null ? $this->config() : $this->baseConfig()->withPolicy($compiled);

        return self::simulateWith($config, $spec);
    }

    /**
     * @param array{method?: string, uri?: string, headers?: array<string, string>, body?: string, ip?: string} $spec
     * @return array{decision: Decision, inputs: int, duration_ms: float}
     */
    public static function simulateWith(Config $config, array $spec): array
    {
        $config = $config->with(['storage' => ['driver' => 'memory'], 'challenge' => ['verify_crawlers' => false], 'log' => ['enabled' => false]]);
        $method = strtoupper((string) ($spec['method'] ?? 'GET'));
        if (preg_match('/^[A-Z]{1,16}$/', $method) !== 1) {
            throw new \InvalidArgumentException('Invalid HTTP method');
        }
        $uri = (string) ($spec['uri'] ?? '/');
        if ($uri === '' || $uri[0] !== '/' || strlen($uri) > 8192) {
            throw new \InvalidArgumentException('The URI must start with "/" (at most 8 KiB)');
        }
        $headers = [
            'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36',
            'Accept' => 'text/html,application/xhtml+xml,*/*;q=0.8',
            'Accept-Language' => 'en-US,en;q=0.9',
            'Accept-Encoding' => 'gzip, deflate, br',
        ];
        foreach ((array) ($spec['headers'] ?? []) as $k => $v) {
            if (is_string($k) && preg_match('/^[A-Za-z0-9-]{1,100}$/', $k) === 1 && is_scalar($v)) {
                $headers[$k] = substr((string) $v, 0, 8192);
            }
        }
        $ip = (string) ($spec['ip'] ?? '203.0.113.10');
        if (!IpUtils::isValid($ip)) {
            throw new \InvalidArgumentException('Invalid client IP');
        }
        $body = (string) ($spec['body'] ?? '');
        if (strlen($body) > 1048576) {
            throw new \InvalidArgumentException('The body is limited to 1 MiB');
        }
        $engine = new Engine($config, new MemoryStore(), new Analyzer($config));
        $request = Request::create($method, $uri, $headers, $body === '' ? [] : $body, [], $ip, $config);
        $decision = $engine->process($request);
        $analysis = $engine->lastAnalysis();

        return ['decision' => $decision, 'inputs' => $analysis === null ? 0 : $analysis->inputCount, 'duration_ms' => round($analysis === null ? 0.0 : $analysis->durationMs, 3)];
    }

    /**
     * The configuration as layers, for display: Guardian's defaults, the configuration file
     * (including a platform profile, where an edition has one) and the managed policy. Secrets
     * and code are redacted.
     *
     * @return array{defaults: array<string, mixed>, profile: array<string, mixed>|null, file: array<string, mixed>, effective: array<string, mixed>}
     */
    public function configLayers(): array
    {
        return [
            'defaults' => self::redact(Config::defaults()),
            'profile' => null,
            'file' => self::redact($this->baseConfig()->all()),
            'effective' => self::redact($this->config()->all()),
        ];
    }

    /**
     * @param array<mixed> $data
     * @return array<mixed>
     */
    public static function redact(array $data): array
    {
        foreach ($data as $k => $v) {
            if ($k === 'secret') {
                $data[$k] = $v === null ? null : '[redacted]';
            } elseif (is_array($v)) {
                $data[$k] = self::redact($v);
            } elseif ($v instanceof \Closure || is_object($v)) {
                $data[$k] = '[code]';
            }
        }

        return $data;
    }

    /** @return array<string, mixed> */
    public function health(): array
    {
        return Health::collect($this);
    }
}
