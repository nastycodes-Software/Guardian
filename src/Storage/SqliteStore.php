<?php

declare(strict_types=1);

namespace Guardian\Storage;

/**
 * SQLite-backed store (pdo_sqlite). A good choice when many thousands of distinct clients
 * are tracked and a single file is preferred over a directory tree.
 */
final class SqliteStore implements Store
{
    private \PDO $pdo;

    public function __construct(string $file)
    {
        StorageDirectory::prepare(dirname($file));
        $this->pdo = new \PDO('sqlite:' . $file, null, null, [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_TIMEOUT => 3,
        ]);
        $this->pdo->exec('PRAGMA journal_mode=WAL');
        $this->pdo->exec('PRAGMA synchronous=NORMAL');
        $this->pdo->exec('PRAGMA busy_timeout=3000');
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS guardian_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, e REAL NOT NULL)');
        $this->pdo->exec('CREATE INDEX IF NOT EXISTS guardian_kv_e ON guardian_kv (e)');
    }

    public function get(string $key): ?array
    {
        $stmt = $this->pdo->prepare('SELECT v FROM guardian_kv WHERE k = ? AND e > ?');
        $stmt->execute([$key, microtime(true)]);
        $v = $stmt->fetchColumn();
        if ($v === false) {
            return null;
        }
        $d = json_decode((string) $v, true);

        return is_array($d) ? $d : null;
    }

    public function update(string $key, callable $fn, int|\Closure $ttl): ?array
    {
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $new = $fn($this->get($key));
            $ttl = $ttl instanceof \Closure ? ($new === null ? 1 : (int) $ttl($new)) : $ttl;
            if ($new === null) {
                $this->pdo->prepare('DELETE FROM guardian_kv WHERE k = ?')->execute([$key]);
            } else {
                $this->write($key, $new, $ttl);
            }
            $this->pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }

        return $new;
    }

    public function set(string $key, array $value, int $ttl): void
    {
        $this->write($key, $value, $ttl);
    }

    /** @param array<mixed> $value */
    private function write(string $key, array $value, int $ttl): void
    {
        $this->pdo->prepare('INSERT INTO guardian_kv (k, v, e) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, e = excluded.e')
            ->execute([$key, json_encode($value, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION), microtime(true) + max(1, $ttl)]);
    }

    public function delete(string $key): void
    {
        $this->pdo->prepare('DELETE FROM guardian_kv WHERE k = ?')->execute([$key]);
    }

    public function scan(string $prefix): iterable
    {
        $stmt = $this->pdo->prepare("SELECT k, v FROM guardian_kv WHERE substr(k, 1, ?) = ? AND e > ?");
        $stmt->execute([strlen($prefix), $prefix, microtime(true)]);
        while (($row = $stmt->fetch(\PDO::FETCH_ASSOC)) !== false) {
            $d = json_decode((string) $row['v'], true);
            if (is_array($d)) {
                yield (string) $row['k'] => $d;
            }
        }
    }

    public function purge(int $limit = PHP_INT_MAX): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM guardian_kv WHERE k IN (SELECT k FROM guardian_kv WHERE e <= ? LIMIT ?)');
        $stmt->execute([microtime(true), min($limit, PHP_INT_MAX)]);

        return $stmt->rowCount();
    }
}
