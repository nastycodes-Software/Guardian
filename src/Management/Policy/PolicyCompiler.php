<?php

declare(strict_types=1);

namespace Guardian\Management\Policy;

/**
 * Turns a policy document (with its metadata, comments and disabled entries) into the lean
 * overlay that every request loads, and applies such an overlay to a configuration.
 *
 * The compiled overlay is plain data. Entries with an expiry are kept apart and filtered by
 * time on load, so a temporary deny entry or virtual patch lapses on its own without anyone
 * having to rewrite the policy.
 */
final class PolicyCompiler
{
    /**
     * @param array<string, mixed> $doc a normalized document
     * @return array<string, mixed>
     */
    public static function compile(array $doc): array
    {
        $out = [
            'schema' => PolicyDocument::SCHEMA,
            'revision' => (int) ($doc['revision'] ?? 0),
            'hash' => self::hash($doc),
            'settings' => (array) ($doc['settings'] ?? []),
            'lists' => [],
            'exceptions' => [],
            'rules' => [],
            'weights' => (array) ($doc['weights'] ?? []),
            'expiring' => [],
        ];
        foreach ((array) ($doc['lists'] ?? []) as $name => $entries) {
            foreach ((array) $entries as $e) {
                if (isset($e['expires'])) {
                    $out['expiring'][] = ['kind' => 'lists', 'path' => (string) $name, 'value' => $e['value'], 'expires' => (int) $e['expires']];
                } else {
                    $out['lists'][$name][] = $e['value'];
                }
            }
        }
        foreach (['exceptions' => self::exception(...), 'rules' => self::rule(...)] as $kind => $convert) {
            foreach ((array) ($doc[$kind] ?? []) as $e) {
                if (!is_array($e) || !($e['enabled'] ?? true)) {
                    continue;
                }
                $value = $convert($e);
                if (isset($e['expires'])) {
                    $out['expiring'][] = ['kind' => $kind, 'path' => $kind, 'value' => $value, 'expires' => (int) $e['expires']];
                } else {
                    $out[$kind][] = $value;
                }
            }
        }

        return $out;
    }

    /**
     * A stable fingerprint of what a policy enforces (not of who wrote it or when). Used to
     * spot drift between what was saved and what an installation runs.
     *
     * @param array<string, mixed> $doc
     */
    public static function hash(array $doc): string
    {
        $content = [];
        foreach (['settings', 'lists', 'exceptions', 'rules', 'weights'] as $k) {
            $content[$k] = $doc[$k] ?? [];
        }
        // Authorship metadata does not change enforcement.
        foreach (['lists'] as $k) {
            foreach ((array) $content[$k] as $name => $entries) {
                $content[$k][$name] = array_map(static fn ($e) => is_array($e) ? array_intersect_key($e, ['value' => 1, 'expires' => 1]) : $e, (array) $entries);
            }
        }
        foreach (['exceptions', 'rules'] as $k) {
            $content[$k] = array_map(static fn ($e) => is_array($e) ? array_diff_key($e, ['created_at' => 1, 'created_by' => 1, 'comment' => 1]) : $e, (array) $content[$k]);
        }

        return substr(hash('sha256', (string) json_encode($content, JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION)), 0, 16);
    }

    /**
     * Apply a compiled overlay to a merged configuration array. Settings replace, lists append,
     * weights merge. Expired temporary entries are skipped.
     *
     * @param array<string, mixed> $data the configuration (defaults, profile and file merged)
     * @param array<string, mixed> $compiled
     * @return array<string, mixed>
     */
    public static function apply(array $data, array $compiled, int $now): array
    {
        foreach ((array) ($compiled['settings'] ?? []) as $path => $value) {
            if (isset(PolicyDocument::SETTINGS[$path])) {
                self::put($data, (string) $path, $value);
            }
        }
        $append = [];
        foreach ((array) ($compiled['lists'] ?? []) as $path => $values) {
            if (isset(PolicyDocument::LISTS[$path])) {
                $append[$path] = array_values((array) $values);
            }
        }
        $append['exceptions'] = array_values((array) ($compiled['exceptions'] ?? []));
        $append['rules'] = array_values((array) ($compiled['rules'] ?? []));
        foreach ((array) ($compiled['expiring'] ?? []) as $e) {
            if (!is_array($e) || (int) ($e['expires'] ?? 0) <= $now) {
                continue;
            }
            $path = (string) ($e['path'] ?? '');
            if (isset(PolicyDocument::LISTS[$path]) || $path === 'exceptions' || $path === 'rules') {
                $append[$path][] = $e['value'];
            }
        }
        foreach ($append as $path => $values) {
            if ($values === []) {
                continue;
            }
            $current = self::get($data, $path);
            self::put($data, $path, array_values(array_merge(is_array($current) ? array_values($current) : [], $values)));
        }
        foreach ((array) ($compiled['weights'] ?? []) as $glob => $factor) {
            $data['weights'][(string) $glob] = (float) $factor;
        }

        return $data;
    }

    /**
     * @param array<string, mixed> $e
     * @return array<string, mixed>
     */
    private static function exception(array $e): array
    {
        return array_filter([
            'path' => $e['path'] ?? null,
            'methods' => $e['methods'] ?? [],
            'inputs' => $e['inputs'] ?? [],
            'signals' => $e['signals'] ?? [],
            'ips' => $e['ips'] ?? [],
        ], static fn ($v) => $v !== null && $v !== []) + ['policy_id' => $e['id']];
    }

    /**
     * @param array<string, mixed> $e
     * @return array<string, mixed>
     */
    private static function rule(array $e): array
    {
        $message = (string) ($e['message'] ?? '');
        if ($message === '') {
            $message = (string) ($e['description'] ?? '') !== '' ? (string) $e['description'] : 'Virtual patch ' . $e['id'];
        }

        return array_filter([
            'id' => $e['id'],
            'path' => $e['path'] ?? null,
            'methods' => $e['methods'] ?? [],
            'ip' => $e['ip'] ?? [],
            'not_ip' => $e['not_ip'] ?? [],
            'header' => $e['header'] ?? [],
            'input' => $e['input'] ?? null,
            'match' => $e['match'] ?? null,
            'score' => (float) ($e['score'] ?? 100),
            'category' => (string) ($e['category'] ?? 'custom'),
            'message' => mb_strimwidth($message, 0, 200),
        ], static fn ($v) => $v !== null && $v !== []);
    }

    /** @param array<string, mixed> $data */
    private static function get(array $data, string $path): mixed
    {
        foreach (explode('.', $path) as $segment) {
            if (!is_array($data) || !array_key_exists($segment, $data)) {
                return null;
            }
            $data = $data[$segment];
        }

        return $data;
    }

    /** @param array<string, mixed> $data */
    private static function put(array &$data, string $path, mixed $value): void
    {
        $node = &$data;
        foreach (explode('.', $path) as $segment) {
            if (!isset($node[$segment]) || !is_array($node[$segment])) {
                $node[$segment] = [];
            }
            $node = &$node[$segment];
        }
        $node = $value;
    }
}
