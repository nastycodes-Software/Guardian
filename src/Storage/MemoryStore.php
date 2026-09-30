<?php

declare(strict_types=1);

namespace Guardian\Storage;

/** Process-local store for tests and for "storage.driver = memory" (no persistence). */
final class MemoryStore implements Store
{
    /** @var array<string, array{e: float, d: array<mixed>}> */
    private array $items = [];

    /** @var callable(): float */
    private $clock;

    public function __construct(?callable $clock = null)
    {
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function get(string $key): ?array
    {
        $item = $this->items[$key] ?? null;
        if ($item === null) {
            return null;
        }
        if ($item['e'] <= ($this->clock)()) {
            unset($this->items[$key]);

            return null;
        }

        return $item['d'];
    }

    public function update(string $key, callable $fn, int|\Closure $ttl): ?array
    {
        $new = $fn($this->get($key));
        $ttl = $ttl instanceof \Closure ? ($new === null ? 1 : (int) $ttl($new)) : $ttl;
        if ($new === null) {
            unset($this->items[$key]);

            return null;
        }
        $this->set($key, $new, $ttl);

        return $new;
    }

    public function set(string $key, array $value, int $ttl): void
    {
        $this->items[$key] = ['e' => ($this->clock)() + max(1, $ttl), 'd' => $value];
    }

    public function delete(string $key): void
    {
        unset($this->items[$key]);
    }

    public function scan(string $prefix): iterable
    {
        foreach (array_keys($this->items) as $key) {
            if (str_starts_with($key, $prefix) && ($v = $this->get($key)) !== null) {
                yield $key => $v;
            }
        }
    }

    public function purge(int $limit = PHP_INT_MAX): int
    {
        $n = 0;
        $now = ($this->clock)();
        foreach ($this->items as $key => $item) {
            if ($n >= $limit) {
                break;
            }
            if ($item['e'] <= $now) {
                unset($this->items[$key]);
                $n++;
            }
        }

        return $n;
    }
}
