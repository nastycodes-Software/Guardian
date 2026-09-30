<?php

declare(strict_types=1);

namespace Guardian\Storage;

/**
 * Minimal key/value contract Guardian needs. Values are JSON-compatible arrays.
 *
 * Implementations must make update() atomic with respect to concurrent requests
 * for the same key, because client state is a read-modify-write record.
 */
interface Store
{
    /** @return array<mixed>|null */
    public function get(string $key): ?array;

    /**
     * Atomically transform a record. $fn receives the current value (null if absent or expired)
     * and returns the new value, or null to delete it.
     *
     * @param callable(array<mixed>|null): (array<mixed>|null) $fn
     * @param int|\Closure(array<mixed>): int $ttl seconds, or a function of the new value
     * @return array<mixed>|null the stored value
     */
    public function update(string $key, callable $fn, int|\Closure $ttl): ?array;

    /** @param array<mixed> $value */
    public function set(string $key, array $value, int $ttl): void;

    public function delete(string $key): void;

    /**
     * Iterate live records whose key starts with $prefix.
     *
     * @return iterable<string, array<mixed>>
     */
    public function scan(string $prefix): iterable;

    /** Remove expired records; returns how many were removed. */
    public function purge(int $limit = PHP_INT_MAX): int;
}
