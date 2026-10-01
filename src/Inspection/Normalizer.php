<?php

declare(strict_types=1);

namespace Guardian\Inspection;

/**
 * Produces the decoded forms of a value that an attacker may rely on the application,
 * browser or database to decode for them. Detectors run against every variant, so
 * double URL-encoding, HTML entities, JavaScript/Unicode escapes, full-width characters
 * and embedded NUL bytes cannot be used to slip a payload past a pattern.
 */
final class Normalizer
{
    /**
     * @return list<string> the raw value first, followed by distinct decoded forms
     */
    public static function variants(string $value): array
    {
        $variants = [$value];
        $decoded = self::decode($value);
        if ($decoded !== $value) {
            $variants[] = $decoded;
        }

        return $variants;
    }

    /** Apply all decoding layers until the value is stable (bounded). */
    public static function decode(string $value): string
    {
        for ($round = 0; $round < 3; $round++) {
            $before = $value;
            if (str_contains($value, '%')) {
                $value = self::percentDecode($value);
            }
            if (str_contains($value, '&')) {
                $value = self::entityDecode($value);
            }
            if (str_contains($value, '\\')) {
                $value = self::escapeDecode($value);
            }
            if ($value === $before) {
                break;
            }
        }
        // Overlong UTF-8 encodings of "/", "." and "\" (..%c0%af..): decoded by some legacy stacks.
        if (str_contains($value, "\xC0") || str_contains($value, "\xC1") || str_contains($value, "\xE0\x80")) {
            $value = strtr($value, ["\xC0\xAF" => '/', "\xC0\xAE" => '.', "\xC1\x9C" => '\\', "\xE0\x80\xAF" => '/', "\xE0\x80\xAE" => '.', "\xC0\xBC" => '<', "\xC0\xBE" => '>', "\xC0\xA7" => "'", "\xC0\xA2" => '"']);
        }
        if (str_contains($value, "\xEF\xBC") || str_contains($value, "\xEF\xBD")) {
            $value = self::foldFullWidth($value);
        }
        if (str_contains($value, "\0")) {
            $value = str_replace("\0", '', $value);
        }

        return $value;
    }

    private static function percentDecode(string $value): string
    {
        // %uXXXX (IIS-style) first, then standard percent-encoding.
        $value = preg_replace_callback('/%u([0-9a-fA-F]{4})/', static fn (array $m): string => self::codepoint(hexdec($m[1])), $value) ?? $value;

        return rawurldecode($value);
    }

    private static function entityDecode(string $value): string
    {
        // Browsers accept numeric references without the trailing semicolon and with leading zeros.
        $value = preg_replace_callback('/&#(x[0-9a-fA-F]{1,8}|[0-9]{1,10});?/', static function (array $m): string {
            $cp = ($m[1][0] === 'x' || $m[1][0] === 'X') ? hexdec(substr($m[1], 1)) : (int) $m[1];

            return self::codepoint((int) $cp);
        }, $value) ?? $value;

        return html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    private static function escapeDecode(string $value): string
    {
        $value = preg_replace_callback('/\\\\u\{?([0-9a-fA-F]{2,6})\}?/', static fn (array $m): string => self::codepoint(hexdec($m[1])), $value) ?? $value;

        return preg_replace_callback('/\\\\x([0-9a-fA-F]{2})/', static fn (array $m): string => chr((int) hexdec($m[1])), $value) ?? $value;
    }

    private static function foldFullWidth(string $value): string
    {
        // U+FF01..U+FF5E map onto ASCII 0x21..0x7E.
        return preg_replace_callback('/\xEF(?:\xBC[\x81-\xBF]|\xBD[\x80-\x9E])/', static function (array $m): string {
            $cp = mb_ord($m[0], 'UTF-8');

            return $cp === false ? $m[0] : chr($cp - 0xFEE0);
        }, $value) ?? $value;
    }

    private static function codepoint(int|float $cp): string
    {
        $cp = (int) $cp;
        if ($cp < 0 || $cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
            return '';
        }

        return mb_chr($cp, 'UTF-8') ?: '';
    }
}
