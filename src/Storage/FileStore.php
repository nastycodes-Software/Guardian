<?php

declare(strict_types=1);

namespace Guardian\Storage;

/**
 * Dependency-free persistent store: one small file per key, sharded into 256 directories,
 * guarded by flock(). Different clients never contend for the same lock.
 *
 * Files carry a "<?php exit; ?>" preamble and a .php extension so that, should the storage
 * directory ever be web-reachable, any PHP-executing server returns an empty response instead
 * of leaking client data.
 */
final class FileStore implements Store
{
    private const PREAMBLE = "<?php exit; ?>\n";

    public function __construct(private readonly string $dir)
    {
        StorageDirectory::prepare($dir);
    }

    public function get(string $key): ?array
    {
        $file = $this->file($key);
        $fh = @fopen($file, 'rb');
        if ($fh === false) {
            return null;
        }
        try {
            if (!flock($fh, LOCK_SH)) {
                return null;
            }
            $record = self::decode((string) stream_get_contents($fh));
        } finally {
            fclose($fh);
        }
        if ($record === null || $record['e'] <= microtime(true)) {
            return null;
        }

        return $record['d'];
    }

    public function update(string $key, callable $fn, int|\Closure $ttl): ?array
    {
        $file = $this->file($key);
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $fh = @fopen($file, 'c+b');
        if ($fh === false) {
            throw new StorageException("Cannot open state file {$file}");
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                throw new StorageException("Cannot lock state file {$file}");
            }
            $record = self::decode((string) stream_get_contents($fh));
            $current = ($record !== null && $record['e'] > microtime(true)) ? $record['d'] : null;
            $new = $fn($current);
            $ttl = $ttl instanceof \Closure ? ($new === null ? 1 : (int) $ttl($new)) : $ttl;
            ftruncate($fh, 0);
            rewind($fh);
            if ($new !== null) {
                fwrite($fh, self::encode($key, $new, $ttl));
                fflush($fh);
            }
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
        if ($new === null) {
            @unlink($file);
        }

        return $new;
    }

    public function set(string $key, array $value, int $ttl): void
    {
        $this->update($key, static fn () => $value, $ttl);
    }

    public function delete(string $key): void
    {
        @unlink($this->file($key));
    }

    public function scan(string $prefix): iterable
    {
        $now = microtime(true);
        foreach (glob($this->dir . '/*/*.php', GLOB_NOSORT) ?: [] as $file) {
            $record = self::decode((string) @file_get_contents($file));
            if ($record !== null && $record['e'] > $now && str_starts_with($record['k'], $prefix)) {
                yield $record['k'] => $record['d'];
            }
        }
    }

    public function purge(int $limit = PHP_INT_MAX): int
    {
        $removed = 0;
        $now = microtime(true);
        $shards = glob($this->dir . '/*', GLOB_ONLYDIR | GLOB_NOSORT) ?: [];
        shuffle($shards);
        foreach ($shards as $shard) {
            foreach (glob($shard . '/*.php', GLOB_NOSORT) ?: [] as $file) {
                if ($removed >= $limit) {
                    return $removed;
                }
                $record = self::decode((string) @file_get_contents($file));
                if ($record === null || $record['e'] <= $now) {
                    // Re-check under lock so we never delete a record being written.
                    $fh = @fopen($file, 'c+b');
                    if ($fh !== false && flock($fh, LOCK_EX | LOCK_NB)) {
                        $again = self::decode((string) stream_get_contents($fh));
                        $expired = $again === null || $again['e'] <= $now;
                        flock($fh, LOCK_UN);
                        fclose($fh);
                        if ($expired && @unlink($file)) {
                            $removed++;
                        }
                    } elseif ($fh !== false) {
                        fclose($fh);
                    }
                }
            }
        }

        return $removed;
    }

    private function file(string $key): string
    {
        $hash = hash('sha256', $key);

        return $this->dir . '/' . substr($hash, 0, 2) . '/' . substr($hash, 2, 40) . '.php';
    }

    /** @param array<mixed> $value */
    private static function encode(string $key, array $value, int $ttl): string
    {
        return self::PREAMBLE . json_encode(
            ['k' => $key, 'e' => microtime(true) + max(1, $ttl), 'd' => $value],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION,
        );
    }

    /** @return array{k: string, e: float, d: array<mixed>}|null */
    private static function decode(string $raw): ?array
    {
        if ($raw === '') {
            return null;
        }
        if (str_starts_with($raw, self::PREAMBLE)) {
            $raw = substr($raw, strlen(self::PREAMBLE));
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data['k'], $data['e']) || !is_array($data['d'] ?? null)) {
            return null;
        }

        return ['k' => (string) $data['k'], 'e' => (float) $data['e'], 'd' => $data['d']];
    }
}
