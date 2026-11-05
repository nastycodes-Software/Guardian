<?php

declare(strict_types=1);

namespace Guardian\Management\Policy;

use Guardian\Config;
use Guardian\Detection\Signal;
use Guardian\Http\IpUtils;

/**
 * The schema of a managed policy: what the CLI (and the desktop app through it) may change on an
 * installation, on top of its configuration file.
 *
 * A policy can only touch a fixed set of settings. Everything that decides *how* Guardian runs
 * (storage, the secret, trusted proxies, fail-open, inspection limits, headers, mode "off") stays
 * in the configuration file, which is code and is protected like code. Whoever can only edit the
 * policy can therefore tune protection, but it cannot read the secret, redirect storage, make Guardian
 * trust forged client addresses or switch it off.
 *
 * Lists (allow/deny entries, exceptions, virtual patches, login paths) are *added* to the
 * configuration file's lists, never replace them, so a policy cannot silently drop an
 * exception, a deny entry or a platform profile's rules that the file or profile defines.
 *
 * Normalized document shape:
 *
 *     schema, revision, updated_at, updated_by, comment, source{type,id}
 *     settings   flat map "path.to.setting" => scalar
 *     lists      "allow.ips" => list<{value, comment, expires, created_at, created_by}>
 *     exceptions list<{id, enabled, comment, path, methods, inputs, signals, ips, expires, ...}>
 *     rules      list<{id, enabled, description, reference, path, methods, ip, not_ip, header,
 *                      input, match, score, category, message, expires, ...}>
 *     weights    "signal.glob" => factor
 */
final class PolicyDocument
{
    public const SCHEMA = 1;

    /**
     * Settings a policy may override: path => [type, constraint...].
     * Types: enum (allowed values), int/num (min, max), bool, text (max length, nullable).
     */
    public const SETTINGS = [
        'mode' => ['enum', [Config::MODE_PROTECT, Config::MODE_MONITOR]],
        'thresholds.block' => ['num', 1, 10000],
        'thresholds.challenge' => ['num', 1, 10000],
        'thresholds.ban' => ['num', 1, 10000],
        'reputation.half_life' => ['int', 60, 604800],
        'reputation.ban_duration' => ['int', 10, 2592000],
        'reputation.ban_max_duration' => ['int', 10, 31536000],
        'reputation.strike_reset' => ['int', 60, 31536000],
        'rate_limit.enabled' => ['bool'],
        'rate_limit.window' => ['int', 1, 86400],
        'rate_limit.max' => ['int', 1, 10000000],
        'rate_limit.penalty' => ['num', 0, 1000],
        'rate_limit.login.window' => ['int', 1, 86400],
        'rate_limit.login.max' => ['int', 1, 100000],
        'rate_limit.login.penalty' => ['num', 0, 1000],
        'behavior.not_found_threshold' => ['int', 1, 100000],
        'behavior.auth_failure_threshold' => ['int', 1, 100000],
        'challenge.enabled' => ['bool'],
        'challenge.difficulty' => ['int', 1, 24],
        'challenge.max_difficulty' => ['int', 1, 24],
        'challenge.clearance_ttl' => ['int', 60, 2592000],
        'challenge.verify_crawlers' => ['bool'],
        'protocol.max_uri_length' => ['int', 256, 1048576],
        'response.contact' => ['text', 200],
        'log.level' => ['enum', ['action', 'signal']],
        'detectors.sqli' => ['bool'],
        'detectors.xss' => ['bool'],
        'detectors.traversal' => ['bool'],
        'detectors.command' => ['bool'],
        'detectors.code' => ['bool'],
        'detectors.ssrf' => ['bool'],
        'detectors.crlf' => ['bool'],
        'detectors.nosql' => ['bool'],
        'detectors.upload' => ['bool'],
        'detectors.protocol' => ['bool'],
        'detectors.recon' => ['bool'],
        'detectors.bot' => ['bool'],
    ];

    /** Lists a policy adds entries to, and how their values are validated. */
    public const LISTS = [
        'allow.ips' => 'ip',
        'deny.ips' => 'ip',
        'allow.paths' => 'regex',
        'deny.paths' => 'regex',
        'allow.user_agents' => 'regex',
        'deny.user_agents' => 'regex',
        'recon.ignore_paths' => 'regex',
        'rate_limit.login.paths' => 'regex',
        'protocol.expected_hosts' => 'host',
    ];

    public const RULE_CATEGORIES = ['custom', 'policy', 'recon', 'scanner', 'bot', ...Signal::ATTACK_CATEGORIES];

    public const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT', 'PROPFIND'];

    private const MAX_ENTRIES = 5000;
    private const MAX_REGEX = 1000;
    private const MAX_TEXT = 500;

    /** @return array<string, mixed> an empty, valid document */
    public static function empty(): array
    {
        return [
            'schema' => self::SCHEMA,
            'revision' => 0,
            'updated_at' => 0,
            'updated_by' => '',
            'comment' => '',
            'source' => ['type' => 'local', 'id' => null],
            'settings' => [],
            'lists' => [],
            'exceptions' => [],
            'rules' => [],
            'weights' => [],
        ];
    }

    /**
     * Validate and normalize a document submitted by an operator. Metadata (revision, author,
     * creation times of existing entries) is taken over from $previous, never from the input.
     *
     * @param array<mixed> $input
     * @param array<string, mixed>|null $previous the current document, if any
     * @return array<string, mixed>
     * @throws PolicyException listing every problem found
     */
    public static function normalize(array $input, string $actor, int $now, ?array $previous = null): array
    {
        $errors = [];
        $previous ??= self::empty();
        $doc = self::empty();
        $doc['revision'] = (int) ($previous['revision'] ?? 0) + 1;
        $doc['updated_at'] = $now;
        $doc['updated_by'] = self::text($actor, 200);
        $doc['comment'] = self::text($input['comment'] ?? '', self::MAX_TEXT);
        $source = is_array($input['source'] ?? null) ? $input['source'] : (is_array($previous['source'] ?? null) ? $previous['source'] : []);
        $doc['source'] = [
            'type' => 'local',
            'id' => is_string($source['id'] ?? null) ? self::text($source['id'], 100) : null,
        ];

        // Settings
        $settings = $input['settings'] ?? [];
        if (!is_array($settings)) {
            $errors['settings'] = 'must be an object';
            $settings = [];
        }
        foreach ($settings as $path => $value) {
            $path = (string) $path;
            if (!isset(self::SETTINGS[$path])) {
                $errors["settings.{$path}"] = 'cannot be managed by a policy (configuration file only)';
                continue;
            }
            if ($value === null && self::SETTINGS[$path][0] !== 'text') {
                continue; // null = inherit from the configuration file
            }
            $error = self::checkSetting(self::SETTINGS[$path], $value, $normalized);
            if ($error !== null) {
                $errors["settings.{$path}"] = $error;
                continue;
            }
            $doc['settings'][$path] = $normalized;
        }
        ksort($doc['settings']);
        $s = $doc['settings'];
        if (isset($s['challenge.difficulty'], $s['challenge.max_difficulty']) && $s['challenge.max_difficulty'] < $s['challenge.difficulty']) {
            $errors['settings.challenge.max_difficulty'] = 'must not be lower than challenge.difficulty';
        }
        if (isset($s['reputation.ban_duration'], $s['reputation.ban_max_duration']) && $s['reputation.ban_max_duration'] < $s['reputation.ban_duration']) {
            $errors['settings.reputation.ban_max_duration'] = 'must not be lower than reputation.ban_duration';
        }

        // Lists
        $lists = $input['lists'] ?? [];
        if (!is_array($lists)) {
            $errors['lists'] = 'must be an object';
            $lists = [];
        }
        foreach ($lists as $name => $entries) {
            $name = (string) $name;
            if (!isset(self::LISTS[$name])) {
                $errors["lists.{$name}"] = 'unknown list';
                continue;
            }
            if (!is_array($entries) || !array_is_list($entries)) {
                $errors["lists.{$name}"] = 'must be a list';
                continue;
            }
            if (count($entries) > self::MAX_ENTRIES) {
                $errors["lists.{$name}"] = 'too many entries (max ' . self::MAX_ENTRIES . ')';
                continue;
            }
            $known = [];
            foreach ((array) ($previous['lists'][$name] ?? []) as $old) {
                if (is_array($old) && isset($old['value'])) {
                    $known[(string) $old['value']] = $old;
                }
            }
            $seen = [];
            $out = [];
            foreach ($entries as $i => $entry) {
                $entry = is_array($entry) ? $entry : ['value' => $entry];
                $value = is_string($entry['value'] ?? null) ? trim($entry['value']) : '';
                $error = self::checkListValue(self::LISTS[$name], $value);
                if ($error !== null) {
                    $errors["lists.{$name}[{$i}]"] = $error;
                    continue;
                }
                if (isset($seen[$value])) {
                    continue;
                }
                $seen[$value] = true;
                $expires = self::expiry($entry['expires'] ?? null, $now, "lists.{$name}[{$i}].expires", $errors);
                $out[] = [
                    'value' => $value,
                    'comment' => self::text($entry['comment'] ?? '', self::MAX_TEXT),
                    'expires' => $expires,
                    'created_at' => (int) ($known[$value]['created_at'] ?? $now),
                    'created_by' => (string) ($known[$value]['created_by'] ?? $doc['updated_by']),
                ];
            }
            if ($out !== []) {
                $doc['lists'][$name] = $out;
            }
        }
        ksort($doc['lists']);

        // Exceptions
        $doc['exceptions'] = self::entries($input['exceptions'] ?? [], 'exceptions', $previous, $doc['updated_by'], $now, $errors, self::exception(...));
        // Virtual patches
        $doc['rules'] = self::entries($input['rules'] ?? [], 'rules', $previous, $doc['updated_by'], $now, $errors, self::rule(...));

        // Weights
        $weights = $input['weights'] ?? [];
        if (!is_array($weights)) {
            $errors['weights'] = 'must be an object';
            $weights = [];
        }
        foreach ($weights as $glob => $factor) {
            $glob = (string) $glob;
            if (preg_match('/^[a-z0-9_*?]+(?:\.[a-z0-9_*?]+)?$/', $glob) !== 1) {
                $errors["weights.{$glob}"] = 'must be a signal id or glob such as "bot.*"';
                continue;
            }
            if (!is_int($factor) && !is_float($factor) && !(is_string($factor) && is_numeric($factor))) {
                $errors["weights.{$glob}"] = 'must be a number';
                continue;
            }
            $factor = (float) $factor;
            if ($factor < 0 || $factor > 10) {
                $errors["weights.{$glob}"] = 'must be between 0 and 10';
                continue;
            }
            $doc['weights'][$glob] = $factor;
        }

        if ($errors !== []) {
            throw new PolicyException($errors);
        }

        return $doc;
    }

    /**
     * @param array<mixed> $spec
     */
    private static function checkSetting(array $spec, mixed $value, mixed &$normalized): ?string
    {
        $normalized = $value;
        switch ($spec[0]) {
            case 'enum':
                if (!is_string($value) || !in_array($value, $spec[1], true)) {
                    return 'must be one of ' . implode(', ', $spec[1]);
                }

                return null;
            case 'bool':
                if (!is_bool($value)) {
                    return 'must be true or false';
                }

                return null;
            case 'int':
                if (!is_int($value) && !(is_string($value) && preg_match('/^-?\d+$/', $value) === 1) && !(is_float($value) && floor($value) === $value)) {
                    return 'must be a whole number';
                }
                $normalized = (int) $value;
                break;
            case 'num':
                if (!is_int($value) && !is_float($value) && !(is_string($value) && is_numeric($value))) {
                    return 'must be a number';
                }
                $normalized = (float) $value;
                break;
            case 'text':
                if ($value === null || $value === '') {
                    $normalized = null;

                    return null;
                }
                if (!is_string($value) || strlen($value) > $spec[1] || preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
                    return "must be text without control characters, at most {$spec[1]} bytes";
                }

                return null;
        }
        if ($normalized < $spec[1] || $normalized > $spec[2]) {
            return "must be between {$spec[1]} and {$spec[2]}";
        }

        return null;
    }

    private static function checkListValue(string $kind, string $value): ?string
    {
        if ($value === '') {
            return 'must not be empty';
        }

        return match ($kind) {
            'ip' => self::isIpOrCidr($value) ? null : 'must be an IP address or CIDR range',
            'regex' => self::regexError($value),
            'host' => preg_match('/^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*(?::\d{1,5})?$/i', $value) === 1 ? null : 'must be a host name',
            default => 'unknown list type',
        };
    }

    public static function isIpOrCidr(string $value): bool
    {
        if (IpUtils::isValid($value)) {
            return true;
        }
        if (preg_match('#^([^/]+)/(\d{1,3})$#', $value, $m) !== 1 || !IpUtils::isValid($m[1])) {
            return false;
        }

        return (int) $m[2] <= (IpUtils::isIpv6($m[1]) ? 128 : 32);
    }

    /** Null when $regex is a usable PCRE pattern for Guardian, else the problem. */
    public static function regexError(string $regex): ?string
    {
        if (strlen($regex) > self::MAX_REGEX) {
            return 'pattern is too long (max ' . self::MAX_REGEX . ' bytes)';
        }
        if (preg_match('/^([^a-zA-Z0-9\\\\\s])/', $regex, $m) !== 1) {
            return 'must be a delimited regular expression such as #^/admin#';
        }
        if (str_contains($regex, "\0")) {
            return 'must not contain NUL bytes';
        }
        // The "e" modifier is gone since PHP 7, but refuse any modifier list that is not plain.
        $close = ['(' => ')', '[' => ']', '{' => '}', '<' => '>'][$m[1]] ?? $m[1];
        $end = strrpos($regex, $close);
        if ($end === false || $end === 0 || preg_match('/^[imsxuADSUXJn]*$/', substr($regex, $end + 1)) !== 1) {
            return 'invalid delimiters or modifiers';
        }
        if (@preg_match($regex, '') === false) {
            return 'invalid regular expression: ' . preg_last_error_msg();
        }

        return null;
    }

    /**
     * @param array<string, string> $errors
     */
    private static function expiry(mixed $value, int $now, string $field, array &$errors): ?int
    {
        if ($value === null || $value === '' || $value === 0) {
            return null;
        }
        // A duration from now: "30m", "12h", "7d", "2w".
        if (is_string($value) && preg_match('/^\s*(\d{1,5})\s*([mhdw])\s*$/i', $value, $m) === 1) {
            $value = $now + (int) $m[1] * ['m' => 60, 'h' => 3600, 'd' => 86400, 'w' => 604800][strtolower($m[2])];
        }
        if (is_string($value) && preg_match('/^\d+$/', $value) !== 1) {
            $parsed = strtotime($value);
            $value = $parsed === false ? null : $parsed;
        }
        if (!is_int($value) && !is_float($value) && !is_string($value)) {
            $errors[$field] = 'must be a timestamp, a date or a duration such as 12h or 7d';

            return null;
        }
        $ts = (int) $value;
        if ($ts <= $now) {
            $errors[$field] = 'must be in the future';

            return null;
        }

        return $ts;
    }

    /**
     * @param array<string, mixed> $previous
     * @param array<string, string> $errors
     * @param callable(array<mixed>, string, array<string, string>&): ?array<string, mixed> $parse
     * @return list<array<string, mixed>>
     */
    private static function entries(mixed $items, string $kind, array $previous, string $actor, int $now, array &$errors, callable $parse): array
    {
        if (!is_array($items) || !array_is_list($items)) {
            $errors[$kind] = 'must be a list';

            return [];
        }
        if (count($items) > self::MAX_ENTRIES) {
            $errors[$kind] = 'too many entries';

            return [];
        }
        $known = [];
        foreach ((array) ($previous[$kind] ?? []) as $old) {
            if (is_array($old) && isset($old['id'])) {
                $known[(string) $old['id']] = $old;
            }
        }
        $out = [];
        $ids = [];
        foreach ($items as $i => $item) {
            $field = "{$kind}[{$i}]";
            if (!is_array($item)) {
                $errors[$field] = 'must be an object';
                continue;
            }
            $entry = $parse($item, $field, $errors);
            if ($entry === null) {
                continue;
            }
            $id = $entry['id'];
            if (isset($ids[$id])) {
                $errors["{$field}.id"] = "duplicate id {$id}";
                continue;
            }
            $ids[$id] = true;
            $entry['enabled'] = (bool) ($item['enabled'] ?? true);
            $entry['comment'] = self::text($item['comment'] ?? '', self::MAX_TEXT);
            $entry['expires'] = self::expiry($item['expires'] ?? null, $now, "{$field}.expires", $errors);
            $entry['created_at'] = (int) ($known[$id]['created_at'] ?? $now);
            $entry['created_by'] = (string) ($known[$id]['created_by'] ?? $actor);
            $out[] = $entry;
        }

        return $out;
    }

    /**
     * @param array<mixed> $item
     * @param array<string, string> $errors
     * @return array<string, mixed>|null
     */
    private static function exception(array $item, string $field, array &$errors): ?array
    {
        $before = count($errors);
        $id = self::id($item['id'] ?? null, 'ex');
        if ($id === null) {
            $errors["{$field}.id"] = 'must be 1-64 characters: a-z, 0-9, ".", "_" or "-"';
        }
        $entry = ['id' => (string) $id];
        $entry['path'] = self::optionalRegex($item['path'] ?? null, "{$field}.path", $errors);
        $entry['methods'] = self::methods($item['methods'] ?? [], "{$field}.methods", $errors);
        $entry['inputs'] = self::globs($item['inputs'] ?? [], '/^[a-z]+(?::[^\x00-\x1F\x7F]{1,200})?$|^\*$|^[a-z*]+:\*$/i', "{$field}.inputs", $errors);
        $entry['signals'] = self::globs($item['signals'] ?? [], '/^[a-z0-9_*?]+(?:\.[a-z0-9_*?]+)?$/', "{$field}.signals", $errors);
        $entry['ips'] = self::ips($item['ips'] ?? [], "{$field}.ips", $errors);
        // An exception without signals silences every detector on the path. That is almost
        // never what an operator means, and from a user interface it is one click away from an
        // accidental hole, so a managed exception must name the signals it discards.
        if ($entry['signals'] === [] && !isset($errors["{$field}.signals"])) {
            $errors["{$field}.signals"] = 'name at least one signal or glob (e.g. "xss.*"); an exception for every signal is configuration-file only';
        }
        if ($entry['signals'] === ['*'] || in_array('*', $entry['signals'], true) || in_array('*.*', $entry['signals'], true)) {
            $errors["{$field}.signals"] = 'a wildcard for every signal is configuration-file only';
        }
        if ($entry['path'] === null && $entry['inputs'] === [] && $entry['ips'] === []) {
            $errors["{$field}.path"] = 'limit the exception to a path, inputs or client addresses';
        }

        return count($errors) === $before ? $entry : null;
    }

    /**
     * @param array<mixed> $item
     * @param array<string, string> $errors
     * @return array<string, mixed>|null
     */
    private static function rule(array $item, string $field, array &$errors): ?array
    {
        $before = count($errors);
        $id = self::id($item['id'] ?? null, 'vp');
        if ($id === null) {
            $errors["{$field}.id"] = 'must be 1-64 characters: a-z, 0-9, ".", "_" or "-"';
        }
        $entry = ['id' => (string) $id];
        $entry['description'] = self::text($item['description'] ?? '', self::MAX_TEXT);
        $entry['reference'] = self::text($item['reference'] ?? '', 200);
        $entry['path'] = self::optionalRegex($item['path'] ?? null, "{$field}.path", $errors);
        $entry['methods'] = self::methods($item['methods'] ?? [], "{$field}.methods", $errors);
        $entry['ip'] = self::ips($item['ip'] ?? [], "{$field}.ip", $errors);
        $entry['not_ip'] = self::ips($item['not_ip'] ?? [], "{$field}.not_ip", $errors);
        $entry['input'] = null;
        if (isset($item['input']) && $item['input'] !== '') {
            if (!is_string($item['input']) || preg_match('/^[a-z*]+(?::[^\x00-\x1F\x7F]{1,200})?$/i', $item['input']) !== 1) {
                $errors["{$field}.input"] = 'must be an input location or glob such as "query:file" or "body:*"';
            } else {
                $entry['input'] = $item['input'];
            }
        }
        $entry['match'] = self::optionalRegex($item['match'] ?? null, "{$field}.match", $errors);
        $entry['header'] = [];
        if (isset($item['header']) && $item['header'] !== []) {
            if (!is_array($item['header']) || array_is_list($item['header'])) {
                $errors["{$field}.header"] = 'must map header names to regular expressions';
            } else {
                foreach ($item['header'] as $name => $regex) {
                    $name = strtolower((string) $name);
                    if (preg_match('/^[a-z0-9-]{1,100}$/', $name) !== 1) {
                        $errors["{$field}.header.{$name}"] = 'invalid header name';
                        continue;
                    }
                    $error = is_string($regex) ? self::regexError($regex) : 'must be a regular expression';
                    if ($error !== null) {
                        $errors["{$field}.header.{$name}"] = $error;
                        continue;
                    }
                    $entry['header'][$name] = $regex;
                }
            }
        }
        $score = $item['score'] ?? 100;
        if (!is_numeric($score) || (float) $score < 0 || (float) $score > 1000) {
            $errors["{$field}.score"] = 'must be a number between 0 and 1000';
        }
        $entry['score'] = (float) (is_numeric($score) ? $score : 100);
        $category = (string) ($item['category'] ?? 'custom');
        if (!in_array($category, self::RULE_CATEGORIES, true)) {
            $errors["{$field}.category"] = 'must be one of ' . implode(', ', self::RULE_CATEGORIES);
        }
        $entry['category'] = $category;
        $entry['message'] = self::text($item['message'] ?? '', 200);
        // A rule without a condition matches every request. With a blocking score that is an
        // outage, so a managed rule must say what it looks for.
        if ($entry['path'] === null && $entry['input'] === null && $entry['match'] === null && $entry['header'] === [] && $entry['ip'] === [] && $entry['not_ip'] === []) {
            $errors["{$field}.path"] = 'a virtual patch needs at least one condition: path, input, match, header or client address';
        }

        return count($errors) === $before ? $entry : null;
    }

    private static function id(mixed $value, string $prefix): ?string
    {
        if ($value === null || $value === '') {
            return $prefix . '-' . bin2hex(random_bytes(4));
        }

        return is_string($value) && preg_match('/^[a-z0-9][a-z0-9._-]{0,63}$/i', $value) === 1 ? strtolower($value) : null;
    }

    /** @param array<string, string> $errors */
    private static function optionalRegex(mixed $value, string $field, array &$errors): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        $error = is_string($value) ? self::regexError($value) : 'must be a regular expression';
        if ($error !== null) {
            $errors[$field] = $error;

            return null;
        }

        return $value;
    }

    /**
     * @param array<string, string> $errors
     * @return list<string>
     */
    private static function methods(mixed $value, string $field, array &$errors): array
    {
        if (!is_array($value)) {
            $errors[$field] = 'must be a list of HTTP methods';

            return [];
        }
        $out = [];
        foreach ($value as $m) {
            $m = strtoupper((string) $m);
            if (!in_array($m, self::METHODS, true)) {
                $errors[$field] = "unknown HTTP method {$m}";
                continue;
            }
            $out[$m] = true;
        }

        return array_keys($out);
    }

    /**
     * @param array<string, string> $errors
     * @return list<string>
     */
    private static function globs(mixed $value, string $pattern, string $field, array &$errors): array
    {
        if (!is_array($value)) {
            $errors[$field] = 'must be a list';

            return [];
        }
        $out = [];
        foreach ($value as $g) {
            if (!is_string($g) || preg_match($pattern, $g) !== 1) {
                $errors[$field] = 'invalid entry ' . (is_string($g) ? $g : get_debug_type($g));
                continue;
            }
            $out[$g] = true;
        }

        return array_keys($out);
    }

    /**
     * @param array<string, string> $errors
     * @return list<string>
     */
    private static function ips(mixed $value, string $field, array &$errors): array
    {
        if (!is_array($value)) {
            $errors[$field] = 'must be a list of IP addresses or CIDR ranges';

            return [];
        }
        $out = [];
        foreach ($value as $ip) {
            if (!is_string($ip) || !self::isIpOrCidr(trim($ip))) {
                $errors[$field] = 'invalid address ' . (is_string($ip) ? $ip : get_debug_type($ip));
                continue;
            }
            $out[trim($ip)] = true;
        }

        return array_keys($out);
    }

    private static function text(mixed $value, int $max): string
    {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            return '';
        }
        $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', (string) $value) ?? '';
        if (!mb_check_encoding($value, 'UTF-8')) {
            $value = mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        }

        return mb_strcut(trim($value), 0, $max, 'UTF-8');
    }
}
