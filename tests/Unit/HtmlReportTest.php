<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit;

use Guardian\Report\HtmlReport;
use PHPUnit\Framework\TestCase;

final class HtmlReportTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function event(string $action, string $ip, string $uri, array $signals = [], string $ua = 'Mozilla/5.0', bool $enforced = true, int $ago = 600): array
    {
        return [
            'time' => date('c', time() - $ago), 'incident' => bin2hex(random_bytes(6)), 'action' => $action, 'enforced' => $enforced,
            'mode' => $enforced ? 'protect' : 'monitor', 'reason' => 'test', 'ip' => $ip, 'method' => 'GET', 'uri' => $uri,
            'host' => 'example.test', 'ua' => $ua, 'request_score' => 90, 'client_score' => 120, 'signals' => $signals,
        ];
    }

    public function testLoggedAttackerInputIsRenderedAsText(): void
    {
        $events = [
            self::event('block', '198.51.100.7', '/search?q="><img src=x onerror=alert(1)>', [
                ['id' => 'xss.event_handler', 'category' => 'xss', 'score' => 85, 'message' => '<b>handler</b>', 'location' => 'query:q', 'evidence' => '"><svg onload=alert(1)>'],
            ], '</script><script>alert(document.domain)</script>'),
            self::event('ban', '198.51.100.7', '/index.php?file=../../etc/passwd', [
                ['id' => 'traversal.dotdot', 'category' => 'traversal', 'score' => 95, 'message' => 'traversal', 'location' => 'query:file', 'evidence' => '../../etc/passwd'],
            ]),
        ];
        $bans = [['client' => '198.51.100.7"><script>x()</script>', 'remaining' => 600, 'strikes' => 1, 'reason' => '<i>reason</i>']];

        $html = (new HtmlReport($events, $bans, 'example.test<script>', 'protect', 1, time(), '1.0.0'))->render();

        self::assertSame(1, substr_count(strtolower($html), '<script'), 'only the report\'s own script');
        self::assertStringNotContainsString('<img', $html);
        self::assertStringNotContainsString('<svg onload', $html);
        self::assertStringNotContainsString('<b>handler', $html);
        self::assertStringNotContainsString('<i>reason', $html);
        self::assertStringContainsString('&lt;/script&gt;&lt;script&gt;alert(document.domain)', $html);
        self::assertStringContainsString("Content-Security-Policy\" content=\"default-src 'none'", $html);
        self::assertDoesNotMatchRegularExpression('#(?:src|href)="(?:https?:)?//#', $html, 'no external resources');
    }

    public function testSummarisesThePeriod(): void
    {
        $sqli = [['id' => 'sqli.tautology', 'category' => 'sqli', 'score' => 90, 'message' => 'm', 'location' => 'query:id', 'evidence' => "1' OR '1'='1"]];
        $events = [
            self::event('block', '192.0.2.1', "/login?id=1' OR '1'='1", $sqli),
            self::event('block', '192.0.2.1', "/login?id=1' OR '1'='1", $sqli),
            self::event('challenge', '192.0.2.2', '/wp-login.php'),
            self::event('allow', '192.0.2.3', '/favicon.ico'),
        ];

        $html = (new HtmlReport($events, [], 'example.test', 'protect', 7, time(), '1.0.0'))->render();

        self::assertStringContainsString('2 Angriffe abgewehrt.', $html);
        self::assertStringContainsString('3 Clients in den letzten 7 Tagen.', $html);
        self::assertStringContainsString('SQL-Injection', $html);
        self::assertStringContainsString('Gerade ist niemand gesperrt.', $html);
        self::assertSame(4, substr_count($html, '<details class="ev"'));
        self::assertStringNotContainsString('Monitor-Modus', $html);
    }

    public function testMonitorModeSaysNothingWasEnforced(): void
    {
        $events = [self::event('ban', '192.0.2.9', '/.env', [], 'curl/8', false)];

        $html = (new HtmlReport($events, [], 'example.test', 'monitor', 1, time(), '1.0.0'))->render();

        self::assertStringContainsString('1 Angriff erkannt.', $html);
        self::assertStringContainsString('Monitor-Modus', $html);
        self::assertStringContainsString('nur protokolliert', $html);
    }

    public function testAnEmptyLogStillRenders(): void
    {
        $html = (new HtmlReport([], [], 'example.test', 'protect', 1, time(), '1.0.0'))->render();

        self::assertStringContainsString('Keine Angriffe.', $html);
        self::assertStringContainsString('Keine Ereignisse im Zeitraum.', $html);
        self::assertStringEndsWith('</html>', $html);
    }

    public function testOnlyTheMostRecentEventsAreListed(): void
    {
        $events = [];
        for ($i = HtmlReport::MAX_LISTED + 20; $i > 0; $i--) {
            $events[] = self::event('allow', '192.0.2.4', '/p' . $i, [], 'Mozilla/5.0', true, $i);
        }

        $html = (new HtmlReport($events, [], 'example.test', 'protect', 1, time(), '1.0.0'))->render();

        self::assertSame(HtmlReport::MAX_LISTED, substr_count($html, '<details class="ev"'));
        self::assertStringContainsString('von ' . number_format(HtmlReport::MAX_LISTED + 20, 0, ',', '.'), $html);
        self::assertStringContainsString('/p1<', $html, 'the newest is listed');
        self::assertStringNotContainsString('/p' . (HtmlReport::MAX_LISTED + 20) . '<', $html, 'the oldest is not');
    }
}
