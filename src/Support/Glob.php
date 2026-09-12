<?php

declare(strict_types=1);

namespace Guardian\Support;

/**
 * Minimal glob matcher ("*" and "?" only, case-insensitive). Unlike fnmatch() it treats
 * brackets literally, which matters for locations such as "query:user[name]".
 */
final class Glob
{
    /** @var array<string, string> */
    private static array $cache = [];

    public static function match(string $pattern, string $subject): bool
    {
        if ($pattern === '*' || $pattern === $subject) {
            return true;
        }
        $regex = self::$cache[$pattern] ??= '/^' . str_replace(['\*', '\?'], ['.*', '.'], preg_quote($pattern, '/')) . '$/iDs';

        return preg_match($regex, $subject) === 1;
    }

    /** @param iterable<mixed> $patterns */
    public static function any(iterable $patterns, string $subject): bool
    {
        foreach ($patterns as $p) {
            if (self::match((string) $p, $subject)) {
                return true;
            }
        }

        return false;
    }
}
