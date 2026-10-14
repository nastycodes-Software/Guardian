<?php

declare(strict_types=1);

namespace Guardian\Http;

use Guardian\Config;

/**
 * Immutable snapshot of the incoming HTTP request, decoupled from PHP superglobals
 * so that detection is deterministic and testable.
 */
final class Request
{
    private ?string $normalizedPath = null;

    /**
     * @param array<string, string> $headers lower-cased header names
     * @param array<mixed> $query
     * @param array<mixed> $body parsed body (form fields or decoded JSON)
     * @param array<mixed> $cookies
     * @param list<array{field: string, name: string, type: string, size: int, tmp: string}> $files
     */
    public function __construct(
        public readonly string $method,
        public readonly string $uri,
        public readonly string $path,
        public readonly string $queryString,
        public readonly array $headers,
        public readonly array $query,
        public readonly array $body,
        public readonly array $cookies,
        public readonly array $files,
        public readonly string $rawBody,
        public readonly string $ip,
        public readonly string $remoteAddr,
        public readonly bool $secure,
        public readonly string $protocol = 'HTTP/1.1',
        public readonly float $time = 0.0,
    ) {
    }

    /**
     * The path as a web server routes it: dot segments resolved, repeated slashes and
     * backslashes folded. {@see $path} keeps the client's spelling, which detectors need as
     * evidence; policy decisions must not depend on it, or "/public/../admin" would be judged
     * as "/public/..." while the server runs "/admin".
     */
    public function normalizedPath(): string
    {
        return $this->normalizedPath ??= self::normalizePath($this->path);
    }

    /**
     * Match a path regex against the request.
     *
     * $all = false (for restrictions: deny lists, rate limits, virtual patches): true if the
     * client's spelling or the normalized path matches. $all = true (for relaxations: allow
     * lists, exceptions): only if both match, so a crafted spelling cannot widen what is relaxed.
     */
    public function pathMatches(string $pattern, bool $all = false): bool
    {
        $raw = @preg_match($pattern, $this->path) === 1;
        if ($raw !== $all) {
            return $raw;
        }
        $normalized = $this->normalizedPath();

        return $normalized === $this->path ? $raw : @preg_match($pattern, $normalized) === 1;
    }

    public static function normalizePath(string $path): string
    {
        $path = str_replace('\\', '/', $path);
        $segments = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                array_pop($segments);
                continue;
            }
            $segments[] = $segment;
        }
        $trailing = $segments !== [] && preg_match('#/(?:\.\.?)?$#D', $path) === 1;

        return '/' . implode('/', $segments) . ($trailing ? '/' : '');
    }

    public function header(string $name, string $default = ''): string
    {
        return $this->headers[strtolower($name)] ?? $default;
    }

    public function hasHeader(string $name): bool
    {
        return isset($this->headers[strtolower($name)]);
    }

    public function userAgent(): string
    {
        return $this->header('user-agent');
    }

    public function contentType(): string
    {
        return strtolower(trim(explode(';', $this->header('content-type'))[0]));
    }

    public function host(): string
    {
        return strtolower($this->header('host'));
    }

    /** Request a browser would make by following a link or typing an address. */
    public function isNavigation(): bool
    {
        if ($this->method !== 'GET' && $this->method !== 'HEAD') {
            return false;
        }
        $accept = $this->header('accept');
        $mode = $this->header('sec-fetch-mode');
        if ($mode !== '' && $mode !== 'navigate') {
            return false;
        }

        return $accept === '' || str_contains($accept, 'text/html') || str_contains($accept, '*/*');
    }

    public function wantsJson(): bool
    {
        $accept = $this->header('accept');

        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html')
            || strtolower($this->header('x-requested-with')) === 'xmlhttprequest'
            || $this->contentType() === 'application/json';
    }

    /**
     * Build from PHP's superglobals.
     */
    public static function fromGlobals(Config $config): self
    {
        $server = $_SERVER;
        $headers = [];
        foreach ($server as $key => $value) {
            if (str_starts_with($key, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($key, 5)))] = (string) $value;
            }
        }
        if (isset($server['CONTENT_TYPE'])) {
            $headers['content-type'] = (string) $server['CONTENT_TYPE'];
        }
        if (isset($server['CONTENT_LENGTH'])) {
            $headers['content-length'] = (string) $server['CONTENT_LENGTH'];
        }

        $method = strtoupper((string) ($server['REQUEST_METHOD'] ?? 'GET'));
        $uri = (string) ($server['REQUEST_URI'] ?? '/');
        $remote = (string) ($server['REMOTE_ADDR'] ?? '0.0.0.0');
        $secure = (!empty($server['HTTPS']) && strtolower((string) $server['HTTPS']) !== 'off')
            || (string) ($server['SERVER_PORT'] ?? '') === '443';

        $contentType = strtolower(trim(explode(';', $headers['content-type'] ?? '')[0]));
        $rawBody = '';
        $body = $_POST;
        $maxBody = $config->int('inspect.max_body_bytes');
        $isForm = $contentType === 'application/x-www-form-urlencoded' || $contentType === 'multipart/form-data';
        if (!$isForm && !in_array($method, ['GET', 'HEAD', 'OPTIONS'], true) && $config->bool('inspect.body')) {
            // php://input is re-readable (PHP >= 5.6), so the application can still consume it.
            $stream = @fopen('php://input', 'rb');
            if ($stream !== false) {
                $rawBody = (string) stream_get_contents($stream, $maxBody + 1);
                fclose($stream);
            }
        }

        $resolver = new ClientIpResolver(
            $config->list('trusted_proxies'),
            (string) $config->get('client_ip_header', 'X-Forwarded-For'),
        );
        $ip = $resolver->resolve($remote, $headers);

        return self::assemble(
            $method,
            $uri,
            $headers,
            $_GET,
            $body,
            $_COOKIE,
            self::normalizeFiles($_FILES),
            $rawBody,
            $ip,
            $remote,
            $secure,
            (string) ($server['SERVER_PROTOCOL'] ?? 'HTTP/1.1'),
            (float) ($server['REQUEST_TIME_FLOAT'] ?? microtime(true)),
            $config,
        );
    }

    /**
     * Build a request from raw parts (tests, CLI "check" command, framework adapters).
     *
     * @param array<string, string> $headers
     * @param array<mixed>|string $body form fields, or a raw body string parsed by content type
     * @param array<mixed> $cookies
     */
    public static function create(
        string $method,
        string $uri,
        array $headers = [],
        array|string $body = [],
        array $cookies = [],
        string $ip = '203.0.113.10',
        ?Config $config = null,
        bool $secure = false,
    ): self {
        $config ??= new Config();
        $normalized = [];
        foreach ($headers as $k => $v) {
            $normalized[strtolower((string) $k)] = (string) $v;
        }
        $normalized['host'] ??= 'example.com';

        $parts = explode('?', $uri, 2);
        $query = [];
        if (isset($parts[1])) {
            parse_str($parts[1], $query);
        }

        $raw = '';
        $parsedBody = [];
        if (is_array($body)) {
            $parsedBody = $body;
        } else {
            $raw = $body;
            $ct = strtolower(trim(explode(';', $normalized['content-type'] ?? '')[0]));
            if ($ct === 'application/x-www-form-urlencoded' || ($ct === '' && $raw !== '' && !str_starts_with(ltrim($raw), '{') && !str_starts_with(ltrim($raw), '<'))) {
                parse_str($raw, $parsedBody);
                $raw = '';
            }
        }

        return self::assemble(
            strtoupper($method),
            $uri,
            $normalized,
            $query,
            $parsedBody,
            $cookies,
            [],
            $raw,
            $ip,
            $ip,
            $secure,
            'HTTP/1.1',
            microtime(true),
            $config,
        );
    }

    /**
     * @param array<string, string> $headers
     * @param array<mixed> $query
     * @param array<mixed> $body
     * @param array<mixed> $cookies
     * @param list<array{field: string, name: string, type: string, size: int, tmp: string}> $files
     */
    private static function assemble(
        string $method,
        string $uri,
        array $headers,
        array $query,
        array $body,
        array $cookies,
        array $files,
        string $rawBody,
        string $ip,
        string $remote,
        bool $secure,
        string $protocol,
        float $time,
        Config $config,
    ): self {
        $qpos = strpos($uri, '?');
        $rawPath = $qpos === false ? $uri : substr($uri, 0, $qpos);
        $queryString = $qpos === false ? '' : substr($uri, $qpos + 1);
        // Strip a scheme/authority if a client sent an absolute-form request target.
        if (preg_match('#^[a-z][a-z0-9+.-]*://[^/]*#i', $rawPath, $m)) {
            $rawPath = substr($rawPath, strlen($m[0])) ?: '/';
        }
        $path = rawurldecode($rawPath);

        if ($rawBody !== '' && $body === []) {
            $ct = strtolower(trim(explode(';', $headers['content-type'] ?? '')[0]));
            $trimmed = ltrim($rawBody);
            if (str_contains($ct, 'json') || ($ct === '' && ($trimmed[0] ?? '') === '{')) {
                $decoded = json_decode($rawBody, true, max(2, $config->int('inspect.max_json_depth')));
                if (is_array($decoded)) {
                    $body = $decoded;
                }
            }
        }

        return new self(
            $method,
            $uri,
            $path === '' ? '/' : $path,
            $queryString,
            $headers,
            $query,
            $body,
            $cookies,
            $files,
            $rawBody,
            $ip,
            $remote,
            $secure,
            $protocol,
            $time,
        );
    }

    /**
     * Flatten PHP's awkward $_FILES layout.
     *
     * @param array<mixed> $files
     * @return list<array{field: string, name: string, type: string, size: int, tmp: string}>
     */
    public static function normalizeFiles(array $files): array
    {
        $out = [];
        $walk = static function (string $field, mixed $name, mixed $type, mixed $size, mixed $tmp) use (&$walk, &$out): void {
            if (is_array($name)) {
                foreach ($name as $k => $n) {
                    $walk($field . '[' . $k . ']', $n, is_array($type) ? ($type[$k] ?? '') : '', is_array($size) ? ($size[$k] ?? 0) : 0, is_array($tmp) ? ($tmp[$k] ?? '') : '');
                }

                return;
            }
            if ($name === null || $name === '') {
                return;
            }
            $out[] = ['field' => $field, 'name' => (string) $name, 'type' => (string) $type, 'size' => (int) $size, 'tmp' => (string) $tmp];
        };
        foreach ($files as $field => $info) {
            if (is_array($info) && isset($info['name'])) {
                $walk((string) $field, $info['name'], $info['type'] ?? '', $info['size'] ?? 0, $info['tmp_name'] ?? '');
            }
        }

        return $out;
    }
}
