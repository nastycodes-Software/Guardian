<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Http\Request;

/**
 * Header-consistency fingerprinting. Real browsers send a predictable set of headers that
 * matches the User-Agent they claim; most bots that spoof a browser User-Agent do not.
 *
 * These signals are deliberately weak (they never block on their own). They raise a
 * client's threat score so that, combined with other behaviour, the client is asked to
 * solve a proof-of-work challenge instead of being blocked outright.
 */
final class BotDetector implements RequestDetector
{
    public const CRAWLER_UA = '/\b(Googlebot|Google-InspectionTool|GoogleOther|AdsBot-Google|Mediapartners-Google|bingbot|BingPreview|msnbot|Applebot|DuckDuckBot|YandexBot|YandexImages|Baiduspider|Slurp|facebookexternalhit|Twitterbot|LinkedInBot)\b/i';

    public function inspectRequest(Request $request): array
    {
        $ua = $request->userAgent();
        if ($ua === '' || !preg_match('/^Mozilla\/5\.0 \(/', $ua) || preg_match(self::CRAWLER_UA, $ua)) {
            return [];
        }
        $browser = match (true) {
            str_contains($ua, 'Edg/') => 'edge',
            str_contains($ua, 'Firefox/') => 'firefox',
            str_contains($ua, 'Chrome/') || str_contains($ua, 'CriOS/') => 'chrome',
            str_contains($ua, 'Safari/') && str_contains($ua, 'Version/') => 'safari',
            default => null,
        };
        if ($browser === null) {
            return [];
        }

        $missing = [];
        $navigation = $request->method === 'GET' && $request->isNavigation();
        if (!$request->hasHeader('accept')) {
            $missing[] = 'Accept';
        }
        if ($navigation && !$request->hasHeader('accept-language')) {
            $missing[] = 'Accept-Language';
        }
        if (!$request->hasHeader('accept-encoding')) {
            $missing[] = 'Accept-Encoding';
        }
        $score = 6.0 * count($missing);

        // Chromium >= 76 sends Sec-Fetch-* metadata on every request over HTTPS.
        if ($request->secure && ($browser === 'chrome' || $browser === 'edge')
            && preg_match('/Chrome\/(\d+)/', $ua, $v) && (int) $v[1] >= 80 && !$request->hasHeader('sec-fetch-mode')) {
            $missing[] = 'Sec-Fetch-Mode';
            $score += 8.0;
        }

        // Ancient engines are almost exclusively spoofed by bots today.
        if (preg_match('/MSIE [2-8]\.|Windows NT [45]\.|Chrome\/(?:[1-5]?\d)\.|Firefox\/(?:[1-3]?\d)\./', $ua)) {
            $score += 10.0;
            $missing[] = 'modern engine';
        }

        if ($score <= 0) {
            return [];
        }

        return [new Signal(
            'bot.header_mismatch',
            'bot',
            min(25.0, $score),
            'Browser User-Agent without matching browser behaviour (' . implode(', ', $missing) . ')',
            'header:user-agent',
            Signal::excerpt($ua, 0, 80),
        )];
    }
}
