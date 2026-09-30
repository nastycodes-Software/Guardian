<?php

declare(strict_types=1);

namespace Guardian\Storage;

/**
 * Shared-memory store (ext-apcu). Fastest option on a single server, but state is lost on
 * restart and is invisible to the CLI (which runs in a separate process).
 */
final class ApcuStore implements Store
{
    public function __construct(private readonly string $namespace = 'guardian:')
    {
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            throw new StorageException('APCu is not available or not enabled (apc.enabled / apc.enable_cli)');
        }
    }

    public function get(string $key): ?array
    {
        $v = apcu_fetch($this->namespace . $key, $ok);

        return $ok && is_array($v) ? $v : null;
    }

    public function update(string $key, callable $fn, int|\Closure $ttl): ?array
    {
        $lock = $this->namespace . 'lock:' . $key;
        $deadline = microtime(true) + 0.5;
        while (!apcu_add($lock, 1, 2)) {
            if (microtime(true) > $deadline) {
                break; // stale lock or extreme contention: proceed rather than stall the request
            }
            usleep(200);
        }
        try {
            $new = $fn($this->get($key));
            $ttl = $ttl instanceof \Closure ? ($new === null ? 1 : (int) $ttl($new)) : $ttl;
            if ($new === null) {
                apcu_delete($this->namespace . $key);
            } else {
                apcu_store($this->namespace . $key, $new, max(1, $ttl));
            }
        } finally {
            apcu_delete($lock);
        }

        return $new;
    }

    public function set(string $key, array $value, int $ttl): void
    {
        apcu_store($this->namespace . $key, $value, max(1, $ttl));
    }

    public function delete(string $key): void
    {
        apcu_delete($this->namespace . $key);
    }

    public function scan(string $prefix): iterable
    {
        $iterator = new \APCUIterator('/^' . preg_quote($this->namespace . $prefix, '/') . '/', APC_ITER_KEY | APC_ITER_VALUE);
        $offset = strlen($this->namespace);
        foreach ($iterator as $item) {
            if (is_array($item['value'])) {
                yield substr((string) $item['key'], $offset) => $item['value'];
            }
        }
    }

    public function purge(int $limit = PHP_INT_MAX): int
    {
        return 0; // APCu expires entries itself
    }
}
