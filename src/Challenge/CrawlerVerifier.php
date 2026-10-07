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
    private const SUFFIXES = [
        'googlebot' => ['.googlebot.com', '.google.com', '.googleusercontent.com'],
        'google' => ['.googlebot.com', '.google.com', '.googleusercontent.com'],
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
        $suffixes = null;
        foreach (self::SUFFIXES as $needle => $list) {
            if (str_contains($claimed, $needle)) {
                $suffixes = $list;
                break;
            }
        }
        if ($suffixes === null) {
            return null; // social preview bots etc. publish no DNS scheme
        }
        $cacheKey = 'crawler:' . $ip;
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
        $host = @gethostbyaddr($ip);
        if (!is_string($host) || $host === $ip) {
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
        if (IpUtils::isIpv6($ip)) {
            $records = @dns_get_record($host, DNS_AAAA);
            if ($records === false || $records === []) {
                return null;
            }
            foreach ($records as $r) {
                if (isset($r['ipv6']) && inet_pton($r['ipv6']) === inet_pton($ip)) {
                    return true;
                }
            }

            return false;
        }

        $addresses = @gethostbynamel($host);
        if ($addresses === false) {
            return null;
        }

        return in_array($ip, $addresses, true);
    }
}
