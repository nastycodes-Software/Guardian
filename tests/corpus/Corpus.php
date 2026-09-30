<?php

declare(strict_types=1);

namespace Guardian\Tests\Corpus;

use Guardian\Analysis\Analyzer;
use Guardian\Config;
use Guardian\Http\Request;

/**
 * Runs the attack and benign corpora through the analyzer the way real traffic arrives:
 * attack payloads as URL-encoded query values, benign values both as query values and as
 * form fields of a POST request.
 */
final class Corpus
{
    public const BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language' => 'en-US,en;q=0.9',
        'Accept-Encoding' => 'gzip, deflate, br',
    ];

    /** @return list<array{0: string, 1: string}> [category, payload] */
    public static function attacks(string $file = 'attacks.txt'): array
    {
        $out = [];
        foreach (file(__DIR__ . '/' . $file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            [$cat, $payload] = explode("\t", $line, 2);
            $out[] = [$cat, $payload];
        }

        return $out;
    }

    /** @return list<string> */
    public static function benign(string $file = 'benign.txt'): array
    {
        $out = [];
        foreach (file(__DIR__ . '/' . $file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            if ($line === '' || str_starts_with($line, '# ')) {
                continue;
            }
            $out[] = $line;
        }

        return $out;
    }

    /**
     * Payloads that already contain percent-encoding are sent as-is (the attacker encoded
     * them); everything else is encoded the way a browser would.
     */
    public static function attackRequest(string $payload, Config $config): Request
    {
        $encoded = preg_match('/%[0-9a-fA-F]{2}/', $payload) ? str_replace([' ', '#', '&'], ['%20', '%23', '%26'], $payload) : rawurlencode($payload);

        return Request::create('GET', '/page?q=' . $encoded, self::BROWSER, [], [], '198.51.100.20', $config);
    }

    /** @return list<Request> */
    public static function benignRequests(string $value, Config $config): array
    {
        return [
            Request::create('GET', '/search?q=' . rawurlencode($value), self::BROWSER, [], [], '198.51.100.21', $config),
            Request::create('POST', '/contact', self::BROWSER + ['Content-Type' => 'application/x-www-form-urlencoded'], ['message' => $value, 'name' => $value], [], '198.51.100.21', $config),
        ];
    }

    /**
     * @return array{detected: array<string, array{0: int, 1: int}>, missed: list<string>, false_positives: list<string>, benign_total: int}
     */
    public static function evaluate(?Config $config = null, string $attackFile = 'attacks.txt', string $benignFile = 'benign.txt'): array
    {
        $config ??= new Config(['storage' => ['driver' => 'memory']]);
        $analyzer = new Analyzer($config);
        $block = (float) $config->get('thresholds.block');
        $detected = [];
        $missed = [];
        foreach (self::attacks($attackFile) as [$cat, $payload]) {
            $detected[$cat] ??= [0, 0];
            $detected[$cat][1]++;
            $a = $analyzer->analyze(self::attackRequest($payload, $config));
            if ($a->score >= $block) {
                $detected[$cat][0]++;
            } else {
                $missed[] = sprintf('[%s] %s  (score %.0f%s)', $cat, $payload, $a->score, $a->top() ? ', ' . $a->top()->id : '');
            }
        }
        $fps = [];
        $benign = self::benign($benignFile);
        foreach ($benign as $value) {
            foreach (self::benignRequests($value, $config) as $req) {
                $a = $analyzer->analyze($req);
                if ($a->score > 0) {
                    $fps[] = sprintf('%s %s  (score %.0f: %s)', $req->method, $value, $a->score, implode(', ', array_map(static fn ($s) => $s->id . '=' . $s->score, $a->signals)));
                }
            }
        }

        return ['detected' => $detected, 'missed' => $missed, 'false_positives' => $fps, 'benign_total' => count($benign) * 2];
    }
}
