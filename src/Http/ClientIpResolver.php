<?php

declare(strict_types=1);

namespace Guardian\Http;

/**
 * Determines the real client address.
 *
 * Forwarding headers are attacker-controlled unless the direct peer is a proxy we trust,
 * so they are ignored by default. When the peer is trusted, the X-Forwarded-For chain is
 * walked from right to left, skipping trusted hops, and the first untrusted address wins.
 */
final class ClientIpResolver
{
    /** @param list<mixed> $trustedProxies */
    public function __construct(
        private readonly array $trustedProxies = [],
        private readonly string $header = 'X-Forwarded-For',
    ) {
    }

    /** @param array<string, string> $headers lower-cased names */
    public function resolve(string $remoteAddr, array $headers): string
    {
        if (!IpUtils::isValid($remoteAddr)) {
            return '0.0.0.0';
        }
        if ($this->trustedProxies === [] || !IpUtils::inRanges($remoteAddr, $this->trustedProxies)) {
            return $remoteAddr;
        }

        $name = strtolower($this->header);
        $value = $headers[$name] ?? '';
        if ($value === '' && $name !== 'x-forwarded-for') {
            $value = $headers['x-forwarded-for'] ?? '';
        }
        if ($value === '' && isset($headers['forwarded'])) {
            $value = self::fromForwarded($headers['forwarded']);
        }
        if ($value === '') {
            return $remoteAddr;
        }

        $chain = array_reverse(array_map('trim', explode(',', $value)));
        $candidate = $remoteAddr;
        foreach ($chain as $hop) {
            $hop = self::stripPort($hop);
            if (!IpUtils::isValid($hop)) {
                break; // malformed chain: stop at the last address we could trust
            }
            $candidate = $hop;
            if (!IpUtils::inRanges($hop, $this->trustedProxies)) {
                break;
            }
        }

        return $candidate;
    }

    private static function stripPort(string $hop): string
    {
        $hop = trim($hop, " \"");
        if (str_starts_with($hop, '[')) { // [2001:db8::1]:443
            $end = strpos($hop, ']');

            return $end === false ? $hop : substr($hop, 1, $end - 1);
        }
        if (substr_count($hop, ':') === 1) { // 192.0.2.1:8080
            return explode(':', $hop)[0];
        }

        return $hop;
    }

    /** RFC 7239: Forwarded: for=192.0.2.60;proto=http, for="[2001:db8::1]" */
    private static function fromForwarded(string $value): string
    {
        $ips = [];
        foreach (explode(',', $value) as $element) {
            foreach (explode(';', $element) as $pair) {
                $kv = explode('=', trim($pair), 2);
                if (count($kv) === 2 && strtolower($kv[0]) === 'for') {
                    $ips[] = trim($kv[1], '"');
                }
            }
        }

        return implode(',', $ips);
    }
}
