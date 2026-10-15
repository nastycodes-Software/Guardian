<?php

declare(strict_types=1);

namespace Guardian\Challenge;

/**
 * Stateless proof-of-work challenges and clearance tokens.
 *
 * A challenge is an HMAC-signed token bound to the client identity and an expiry. The browser
 * searches for a nonce such that SHA-256(token ":" nonce) starts with N zero bits, which costs
 * a real browser a fraction of a second but makes large-scale automated crawling expensive and
 * stops HTTP-library bots outright (they do not execute JavaScript). On success the client
 * receives an HMAC-signed clearance cookie bound to its identity and User-Agent.
 *
 * No server-side storage is needed for either token, except the ids of challenges already
 * solved: {@see challengeId()} lets the caller refuse a replayed solution.
 */
final class ProofOfWork
{
    public function __construct(private readonly string $secret)
    {
        if (strlen($secret) < 16) {
            throw new \InvalidArgumentException('Guardian: secret must be at least 16 bytes');
        }
    }

    public function issue(string $clientKey, int $difficulty, int $ttl, ?float $now = null): string
    {
        $payload = [
            'c' => self::fingerprint($clientKey),
            'd' => $difficulty,
            'e' => (int) (($now ?? microtime(true)) + $ttl),
            'r' => bin2hex(random_bytes(8)),
        ];

        return $this->sign('pow', $payload);
    }

    /**
     * Verify a solved challenge. Returns null on success or a short reason on failure.
     */
    public function verify(string $token, string $nonce, string $clientKey, ?float $now = null): ?string
    {
        $payload = $this->unsign('pow', $token);
        if ($payload === null) {
            return 'invalid token';
        }
        if ((int) ($payload['e'] ?? 0) < ($now ?? microtime(true))) {
            return 'expired';
        }
        if (!hash_equals((string) ($payload['c'] ?? ''), self::fingerprint($clientKey))) {
            return 'client mismatch';
        }
        if (strlen($nonce) > 32 || !ctype_alnum($nonce)) {
            return 'malformed nonce';
        }
        if (!self::meetsDifficulty(hash('sha256', $token . ':' . $nonce, true), (int) ($payload['d'] ?? 32))) {
            return 'insufficient work';
        }

        return null;
    }

    /**
     * The random id of a validly signed challenge token, or null. Tokens are stateless, so the
     * caller records spent ids to make every solution single-use.
     */
    public function challengeId(string $token): ?string
    {
        $id = $this->unsign('pow', $token)['r'] ?? null;

        return is_string($id) && $id !== '' ? $id : null;
    }

    public function clearance(string $clientKey, string $userAgent, int $ttl, ?float $now = null): string
    {
        return $this->sign('clr', [
            'c' => self::fingerprint($clientKey),
            'u' => substr(hash('sha256', $userAgent), 0, 16),
            'e' => (int) (($now ?? microtime(true)) + $ttl),
        ]);
    }

    public function validClearance(string $cookie, string $clientKey, string $userAgent, ?float $now = null): bool
    {
        if ($cookie === '' || strlen($cookie) > 512) {
            return false;
        }
        $payload = $this->unsign('clr', $cookie);

        return $payload !== null
            && (int) ($payload['e'] ?? 0) >= ($now ?? microtime(true))
            && hash_equals((string) ($payload['c'] ?? ''), self::fingerprint($clientKey))
            && hash_equals((string) ($payload['u'] ?? ''), substr(hash('sha256', $userAgent), 0, 16));
    }

    public static function meetsDifficulty(string $binaryHash, int $bits): bool
    {
        $full = intdiv($bits, 8);
        for ($i = 0; $i < $full; $i++) {
            if ($binaryHash[$i] !== "\0") {
                return false;
            }
        }
        $rest = $bits % 8;

        return $rest === 0 || (ord($binaryHash[$full]) >> (8 - $rest)) === 0;
    }

    /** Reference solver (used by tests and the CLI self-test). */
    public static function solve(string $token, int $bits, int $limit = 50_000_000): ?string
    {
        for ($n = 0; $n < $limit; $n++) {
            $nonce = base_convert((string) $n, 10, 36);
            if (self::meetsDifficulty(hash('sha256', $token . ':' . $nonce, true), $bits)) {
                return $nonce;
            }
        }

        return null;
    }

    private static function fingerprint(string $clientKey): string
    {
        return substr(hash('sha256', $clientKey), 0, 16);
    }

    /** @param array<string, mixed> $payload */
    private function sign(string $purpose, array $payload): string
    {
        $body = self::b64(json_encode($payload, JSON_UNESCAPED_SLASHES));

        return $body . '.' . self::b64(hash_hmac('sha256', $purpose . '|' . $body, $this->secret, true));
    }

    /** @return array<string, mixed>|null */
    private function unsign(string $purpose, string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 2) {
            return null;
        }
        $expected = self::b64(hash_hmac('sha256', $purpose . '|' . $parts[0], $this->secret, true));
        if (!hash_equals($expected, $parts[1])) {
            return null;
        }
        $json = base64_decode(strtr($parts[0], '-_', '+/'), true);
        $data = $json === false ? null : json_decode($json, true);

        return is_array($data) ? $data : null;
    }

    private static function b64(string|false $data): string
    {
        return rtrim(strtr(base64_encode((string) $data), '+/', '-_'), '=');
    }
}
