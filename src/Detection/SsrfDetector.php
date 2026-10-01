<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Http\IpUtils;
use Guardian\Inspection\Input;

/**
 * Server-side request forgery: URLs in parameters that point at cloud metadata services,
 * loopback/internal addresses (including decimal/hex/octal IP encodings) or exotic schemes
 * (gopher, dict, ...) used to talk to internal services.
 */
final class SsrfDetector implements InputDetector
{
    private const METADATA_HOSTS = ['169.254.169.254', 'metadata.google.internal', 'metadata', '100.100.100.200', 'fd00:ec2::254', '169.254.170.2', 'metadata.azure.com', 'instance-data', 'instance-data.ec2.internal'];

    public function inspect(Input $input, string $value): array
    {
        // Only parameters an application might fetch; headers such as Referer legitimately carry URLs.
        if ($input->source !== Input::QUERY && $input->source !== Input::BODY && $input->source !== Input::RAW) {
            return [];
        }
        if (!str_contains($value, '://') && !str_starts_with(ltrim($value), '//')) {
            return [];
        }
        if (!preg_match('#(?:^|[\s"\'=(,])((gopher|dict|ldap|ldaps|tftp|jar|netdoc|sftp|ftp|https?|ws|wss)?:?//([^\s/?\#"\'<>]+))#i', $value, $m, PREG_OFFSET_CAPTURE)) {
            return [];
        }
        $scheme = strtolower($m[2][0] ?? '');
        $authority = $m[3][0];
        $pos = (int) $m[1][1];
        $host = strtolower(preg_replace('/^.*@/', '', $authority) ?? $authority); // strip userinfo
        if (str_starts_with($host, '[')) {
            $host = substr($host, 1, (int) strpos($host, ']') - 1);
        } else {
            $host = preg_replace('/:\d*$/', '', $host) ?? $host;
        }
        $host = rtrim($host, '.');
        // Wildcard DNS services resolve names that embed an IP: 169.254.169.254.nip.io, 10-0-0-1.sslip.io
        if (preg_match('/^(?:[\w-]+\.)*?(\d{1,3}[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})\.(?:nip\.io|sslip\.io|xip\.io|nip\.direct|traefik\.me|localtest\.me)$/', $host, $wm)) {
            $host = str_replace('-', '.', $wm[1]);
        }
        // IPv4-mapped IPv6: [::ffff:169.254.169.254] / [::ffff:a9fe:a9fe]
        if (str_contains($host, ':') && ($bin = @inet_pton($host)) !== false && strlen($bin) === 16 && str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            $host = (string) inet_ntop(substr($bin, 12));
        }

        $signal = static fn (string $id, float $score, string $msg): array => [new Signal($id, 'ssrf', $score, $msg, $input->location(), Signal::excerpt($value, $pos))];

        if (in_array($host, self::METADATA_HOSTS, true)) {
            return $signal('ssrf.metadata', 95.0, "URL targets a cloud metadata service ({$host})");
        }
        if (in_array($scheme, ['gopher', 'dict', 'ldap', 'ldaps', 'tftp', 'jar', 'netdoc'], true)) {
            return $signal('ssrf.scheme', 80.0, "URL with {$scheme}:// scheme, used to reach internal services");
        }
        // Obfuscated IPv4: 2130706433, 0x7f000001, 0177.0.0.1, 127.1
        if (preg_match('/^(?:0x[0-9a-f]{1,8}|\d{8,10}|0[0-7]{1,3}(?:\.[0-7x\d]+){0,3}|(?:0x[0-9a-f]{1,2}\.){1,3}0x?[0-9a-f]{1,2})$/i', $host) || preg_match('/^\d{1,3}\.\d{1,8}$/', $host)) {
            return $signal('ssrf.obfuscated_ip', 75.0, 'URL host is an obfuscated IP address');
        }
        if ($host === 'localhost' || str_ends_with($host, '.localhost') || $host === '0' || $host === '0.0.0.0'
            || (IpUtils::isValid($host) && IpUtils::inRanges($host, ['127.0.0.0/8', '::1/128', '0.0.0.0/8', '::ffff:127.0.0.0/104']))
            || in_array($host, ['localtest.me', 'lvh.me', 'nip.io', '127.0.0.1.nip.io', 'spoofed.burpcollaborator.net'], true)
            || preg_match('/^127\.\d+\.\d+\.\d+\.(?:nip|sslip|xip)\.io$/', $host)) {
            // Developers paste localhost URLs all the time; this is supporting evidence only.
            return $signal('ssrf.loopback', 35.0, 'URL targets the loopback interface');
        }
        if (IpUtils::isValid($host) && IpUtils::inRanges($host, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', 'fc00::/7', 'fe80::/10', '100.64.0.0/10'])) {
            return $signal('ssrf.internal', 30.0, 'URL targets a private network address');
        }

        return [];
    }
}
