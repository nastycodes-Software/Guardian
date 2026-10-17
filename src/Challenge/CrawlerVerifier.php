<?php

declare(strict_types=1);

namespace Guardian\Challenge;

use Guardian\Detection\BotDetector;
use Guardian\Http\IpUtils;
use Guardian\Storage\Store;

/**
 * Forward-confirmed reverse DNS verification for clients that claim to be a search engine,
 * as documented by Google, Bing, Apple, Yandex and Baidu. Verified crawlers are never
 * challenged (which would hurt SEO); impostors are reported.
 *
 * DNS lookups are only performed lazily (when a challenge would be issued) and the result is
 * cached for a day, so normal traffic never pays for them.
 */
class CrawlerVerifier
{
    /**
     * Only domains whose PTR records the search engine alone controls. In particular not
     * googleusercontent.com: every Google Cloud VM reverse-resolves to *.bc.googleusercontent.com
     * and forward-confirms, so anyone could rent a "verified Googlebot" for a few cents.
     */
    private const SUFFIXES = [
        'googlebot' => ['.googlebot.com', '.google.com'],
        'google' => ['.googlebot.com', '.google.com'],
        'adsbot' => ['.google.com'],
        'mediapartners' => ['.googlebot.com', '.google.com'],
        'bingbot' => ['.search.msn.com'],
        'bingpreview' => ['.search.msn.com'],
        'msnbot' => ['.search.msn.com'],
        'applebot' => ['.applebot.apple.com'],
        'yandex' => ['.yandex.ru', '.yandex.net', '.yandex.com'],
        'baiduspider' => ['.crawl.baidu.com', '.crawl.baidu.jp'],
        'duckduckbot' => ['.duckduckgo.com'],
    ];

    public function __construct(private readonly Store $store)
    {
    }

    /** Name of the crawler the User-Agent claims to be, or null. */
    public static function claimed(string $userAgent): ?string
    {
        return preg_match(BotDetector::CRAWLER_UA, $userAgent, $m) ? strtolower($m[1]) : null;
    }

    /**
     * @return bool|null true = verified, false = impostor, null = not a crawler / cannot tell
     */
    public function verify(string $ip, string $userAgent): ?bool
    {
        $claimed = self::claimed($userAgent);
        if ($claimed === null) {
            return null;
        }
        $family = null;
        foreach (array_keys(self::SUFFIXES) as $needle) {
            if (str_contains($claimed, $needle)) {
                $family = $needle;
                break;
            }
        }
        if ($family === null) {
            return null; // social preview bots etc. publish no DNS scheme
        }
        $suffixes = self::SUFFIXES[$family];
        // Per crawler family: an address verified as one search engine is not another one.
        $cacheKey = 'crawler:' . $family . ':' . $ip;
        $cached = $this->store->get($cacheKey);
        if ($cached !== null) {
            return (bool) $cached['ok'];
        }
        $ok = $this->lookup($ip, $suffixes);
        if ($ok === null) {
            return null; // resolver failure: neither trust nor punish, and do not cache
        }
        $this->store->set($cacheKey, ['ok' => $ok, 'ua' => $claimed], 86400);

        return $ok;
    }

    /**
     * Forward-confirmed reverse DNS.
     *
     * @param list<string> $suffixes
     * @return bool|null true = confirmed, false = definite mismatch, null = DNS gave no answer
     */
    protected function lookup(string $ip, array $suffixes): ?bool
    {
        if (!IpUtils::isValid($ip)) {
            return false;
        }
        $host = $this->reverse($ip);
        if ($host === null || $host === $ip) {
            // No PTR record or the resolver failed. The published crawler ranges all have PTR
            // records, but a resolver outage must not mark a real crawler as fake for a day.
            return null;
        }
        $host = strtolower(rtrim($host, '.'));
        $match = false;
        foreach ($suffixes as $suffix) {
            if (str_ends_with($host, $suffix)) {
                $match = true;
                break;
            }
        }
        if (!$match) {
            return false;
        }
        $addresses = $this->forward($host, IpUtils::isIpv6($ip));
        if ($addresses === null) {
            return null;
        }
        $bin = inet_pton($ip);
        foreach ($addresses as $address) {
            if (@inet_pton($address) === $bin) {
                return true;
            }
        }

        return false;
    }

    /** PTR lookup; null when there is no answer. */
    protected function reverse(string $ip): ?string
    {
        $host = @gethostbyaddr($ip);

        return is_string($host) && $host !== '' ? $host : null;
    }

    /**
     * A or AAAA lookup; null when there is no answer.
     *
     * @return list<string>|null
     */
    protected function forward(string $host, bool $ipv6): ?array
    {
        if ($ipv6) {
            $records = @dns_get_record($host, DNS_AAAA);
            $addresses = [];
            foreach (is_array($records) ? $records : [] as $r) {
                if (isset($r['ipv6']) && is_string($r['ipv6'])) {
                    $addresses[] = $r['ipv6'];
                }
            }

            return $addresses === [] ? null : $addresses;
        }
        $addresses = @gethostbynamel($host);

        return is_array($addresses) && $addresses !== [] ? $addresses : null;
    }
}
