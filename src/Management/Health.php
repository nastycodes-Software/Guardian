<?php

declare(strict_types=1);

namespace Guardian\Management;

use Guardian\Behavior\ClientTracker;
use Guardian\Config;
use Guardian\Guardian;
use Guardian\Management\Policy\PolicyCompiler;
use Guardian\Storage\StoreFactory;

/**
 * A health and version snapshot of one installation, with checks an operator should act on.
 * Reported by `guardian health`, which the desktop app reads over SSH. It never contains the
 * secret or client data.
 */
final class Health
{
    public const OK = 'ok';
    public const INFO = 'info';
    public const WARN = 'warn';
    public const FAIL = 'fail';

    /** End of security support per PHP branch (php.net/supported-versions). */
    public const PHP_SECURITY_SUPPORT = [
        '8.1' => '2025-12-31',
        '8.2' => '2026-12-31',
        '8.3' => '2027-12-31',
        '8.4' => '2028-12-31',
        '8.5' => '2029-12-31',
    ];

    /** @return array<string, mixed> */
    public static function collect(Installation $installation, ?int $now = null): array
    {
        $now ??= time();
        $checks = [];
        $add = static function (string $id, string $status, string $message) use (&$checks): void {
            $checks[] = ['id' => $id, 'status' => $status, 'message' => $message];
        };

        $config = $installation->config();
        $storage = $installation->storagePath();
        $driver = StoreFactory::driver($config);
        $writable = is_dir($storage) && is_writable($storage);
        $free = $writable ? @disk_free_space($storage) : false;

        // Client state
        $tracked = 0;
        $banned = 0;
        $storageError = null;
        try {
            $t = microtime(true);
            foreach ($installation->engine()->store()->scan('c:') as $state) {
                $tracked++;
                if (ClientTracker::isBanned($state, $t)) {
                    $banned++;
                }
            }
        } catch (\Throwable $e) {
            $storageError = $e->getMessage();
        }

        // Event log
        $logDir = $installation->eventDir();
        $logFiles = glob($logDir . '/guardian-*.log.php') ?: [];
        $logBytes = 0;
        $lastWrite = null;
        foreach ($logFiles as $f) {
            $logBytes += (int) @filesize($f);
            $lastWrite = max($lastWrite ?? 0, (int) @filemtime($f));
        }

        // Policy
        $store = $installation->policies();
        $doc = $store->document();
        $active = $store->active();
        $applied = $config->policy();

        // Checks
        $add('storage', $writable && $storageError === null ? self::OK : self::FAIL, $writable && $storageError === null
            ? "Storage ({$driver}) is writable"
            : 'Storage is not usable: ' . ($storageError ?? "{$storage} is not writable by " . self::user()));
        if ($free !== false && $free < 100 * 1048576) {
            $add('disk', self::WARN, 'Less than 100 MiB free on the storage volume');
        }
        if ($driver === 'apcu') {
            $add('apcu', self::WARN, 'APCu state is per web server process pool: the CLI cannot see bans and clients');
        }
        $branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        $eol = self::phpSupportEnds($branch);
        if ($eol !== null && strtotime($eol . ' 23:59:59') < $now) {
            $add('php', self::WARN, "PHP {$branch} no longer receives security fixes (since {$eol}); upgrade PHP");
        } elseif ($eol !== null && strtotime($eol) - $now < 90 * 86400) {
            $add('php', self::INFO, "PHP {$branch} security support ends on {$eol}");
        } else {
            $add('php', self::OK, 'PHP ' . PHP_VERSION . ' is supported');
        }
        $add('mode', match ($config->mode()) {
            Config::MODE_PROTECT => self::OK,
            Config::MODE_MONITOR => self::WARN,
            default => self::FAIL,
        }, match ($config->mode()) {
            Config::MODE_PROTECT => 'Protect mode: decisions are enforced',
            Config::MODE_MONITOR => 'Monitor mode: attacks are logged but not stopped',
            default => 'Guardian is switched off',
        });
        if (!$config->bool('log.enabled')) {
            $add('log', self::WARN, 'The event log is disabled: nothing can be investigated or monitored');
        }
        if ($config->list('trusted_proxies') === []) {
            $add('proxies', self::INFO, 'No trusted proxies: client addresses are taken from the connection. Behind a load balancer or CDN, configure trusted_proxies');
        }
        if (!is_string($config->get('storage.path')) || $config->get('storage.path') === '') {
            $add('storage_path', self::INFO, 'Storage lives inside the Guardian directory; a path outside any web root is safer');
        }
        if (!$config->bool('fail_open')) {
            $add('fail_open', self::INFO, 'Fail-closed: an internal error answers 503');
        }
        if ((int) $doc['revision'] > 0 && ($active === null || (int) ($active['revision'] ?? 0) !== (int) $doc['revision'])) {
            $add('policy', self::FAIL, 'The managed policy document and the active overlay differ; save the policy again');
        } elseif ($active !== null && $applied === null && $config->bool('management.policy')) {
            $add('policy', self::FAIL, 'The managed policy could not be applied (see the PHP error log); the configuration file is in force');
        }

        return [
            'collected_at' => $now,
            'version' => Guardian::VERSION,
            'edition' => self::edition(),
            'platform' => null, // the application platform, in editions that recognise one
            'php' => PHP_VERSION,
            'os' => PHP_OS_FAMILY . ' ' . php_uname('r'),
            'hostname' => (string) gethostname(),
            'config_file' => $installation->configFile(),
            'mode' => $config->mode(),
            'storage' => [
                'driver' => $driver,
                'path' => $storage,
                'writable' => $writable,
                'free_bytes' => $free === false ? null : (int) $free,
            ],
            'log' => [
                'enabled' => $config->bool('log.enabled'),
                'level' => (string) $config->get('log.level'),
                'files' => count($logFiles),
                'bytes' => $logBytes,
                'last_write' => $lastWrite,
                'retention_days' => $config->int('log.retention_days'),
            ],
            'clients' => ['tracked' => $tracked, 'banned' => $banned],
            'policy' => [
                'revision' => (int) $doc['revision'],
                'hash' => (int) $doc['revision'] > 0 ? PolicyCompiler::hash($doc) : null,
                'applied_revision' => $applied['revision'] ?? null,
                'updated_at' => (int) $doc['updated_at'] ?: null,
                'updated_by' => (string) $doc['updated_by'],
                'source' => $doc['source'],
            ],
            'thresholds' => [
                'block' => (float) $config->get('thresholds.block'),
                'challenge' => (float) $config->get('thresholds.challenge'),
                'ban' => (float) $config->get('thresholds.ban'),
            ],
            'extensions' => [
                'pdo_sqlite' => extension_loaded('pdo_sqlite'),
                'apcu' => extension_loaded('apcu'),
                'openssl' => extension_loaded('openssl'),
                'mbstring' => extension_loaded('mbstring'),
                'curl' => extension_loaded('curl'),
                'opcache' => function_exists('opcache_get_status'),
            ],
            'checks' => $checks,
            'status' => self::overall($checks),
        ];
    }

    /** The edition of Guardian this installation runs. */
    public static function edition(): string
    {
        return 'standalone';
    }

    /** The end of security support for a PHP branch, when known. */
    public static function phpSupportEnds(string $branch): ?string
    {
        return self::PHP_SECURITY_SUPPORT[$branch] ?? null;
    }

    /** @param list<array{id: string, status: string, message: string}> $checks */
    public static function overall(array $checks): string
    {
        $statuses = array_column($checks, 'status');

        return match (true) {
            in_array(self::FAIL, $statuses, true) => self::FAIL,
            in_array(self::WARN, $statuses, true) => self::WARN,
            default => self::OK,
        };
    }

    private static function user(): string
    {
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $pw = posix_getpwuid(posix_geteuid());
            if (is_array($pw)) {
                return (string) $pw['name'];
            }
        }

        return (string) (getenv('USERNAME') ?: getenv('USER') ?: 'this user');
    }
}
