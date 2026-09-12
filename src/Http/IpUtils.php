<?php

declare(strict_types=1);

namespace Guardian\Http;

/**
 * Address parsing and CIDR matching for IPv4 and IPv6 without extensions.
 */
final class IpUtils
{
    public static function isValid(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    public static function isIpv6(string $ip): bool
    {
        return str_contains($ip, ':');
    }

    /**
     * True if $ip is inside any of the given addresses / CIDR ranges.
     *
     * @param iterable<string> $ranges
     */
    public static function inRanges(string $ip, iterable $ranges): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        foreach ($ranges as $range) {
            if (self::binInRange($bin, (string) $range)) {
                return true;
            }
        }

        return false;
    }

    public static function inRange(string $ip, string $range): bool
    {
        $bin = @inet_pton($ip);

        return $bin !== false && self::binInRange($bin, $range);
    }

    private static function binInRange(string $bin, string $range): bool
    {
        $range = trim($range);
        $bits = null;
        if (str_contains($range, '/')) {
            [$net, $bitsStr] = explode('/', $range, 2);
            if (!ctype_digit($bitsStr)) {
                return false;
            }
            $bits = (int) $bitsStr;
        } else {
            $net = $range;
        }
        $netBin = @inet_pton($net);
        if ($netBin === false) {
            return false;
        }
        // Treat IPv4-mapped IPv6 clients (::ffff:a.b.c.d) as IPv4.
        if (strlen($bin) === 16 && strlen($netBin) === 4 && str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            $bin = substr($bin, 12);
        }
        if (strlen($bin) !== strlen($netBin)) {
            return false;
        }
        $max = strlen($bin) * 8;
        $bits ??= $max;
        if ($bits < 0 || $bits > $max) {
            return false;
        }

        return self::prefix($bin, $bits) === self::prefix($netBin, $bits);
    }

    private static function prefix(string $bin, int $bits): string
    {
        $bytes = intdiv($bits, 8);
        $rest = $bits % 8;
        $out = substr($bin, 0, $bytes);
        if ($rest > 0) {
            $mask = (0xFF << (8 - $rest)) & 0xFF;
            $out .= chr(ord($bin[$bytes]) & $mask);
        }

        return $out;
    }

    /**
     * Identity used for tracking a client. IPv4: the address. IPv6: the configured network prefix,
     * because a single subscriber usually controls a whole /64 and can rotate through it freely.
     */
    public static function clientKey(string $ip, int $ipv6Prefix = 64): string
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return $ip;
        }
        if (strlen($bin) === 16 && str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($bin, 12));
        }
        if (strlen($bin) === 4) {
            return (string) inet_ntop($bin);
        }
        $prefix = max(1, min(128, $ipv6Prefix));
        $net = str_pad(self::prefix($bin, $prefix), 16, "\0");

        return inet_ntop($net) . '/' . $prefix;
    }

    public static function isPrivateOrReserved(string $ip): bool
    {
        return self::isValid($ip)
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }
}
