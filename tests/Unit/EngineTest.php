<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit;

use Guardian\Analysis\Analyzer;
use Guardian\Challenge\CrawlerVerifier;
use Guardian\Config;
use Guardian\Decision\Action;
use Guardian\Engine;
use Guardian\Http\Request;
use Guardian\Storage\MemoryStore;
use PHPUnit\Framework\TestCase;

final class EngineTest extends TestCase
{
    private const BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept' => 'text/html,*/*;q=0.8', 'Accept-Language' => 'en', 'Accept-Encoding' => 'gzip',
    ];

    private float $now = 1_700_000_000.0;
    private MemoryStore $store;

    /** @param array<string, mixed> $overrides */
    private function engine(array $overrides = [], ?CrawlerVerifier $crawlers = null): Engine
    {
        $config = new Config(array_replace_recursive(['storage' => ['driver' => 'memory'], 'challenge' => ['verify_crawlers' => $crawlers !== null]], $overrides));
        $this->store = new MemoryStore(fn () => $this->now);

        return new Engine($config, $this->store, new Analyzer($config), fn () => $this->now, $crawlers);
    }

    private static function get(string $uri, string $ip = '198.51.100.5', array $headers = []): Request
    {
        return Request::create('GET', $uri, $headers + self::BROWSER, [], [], $ip);
    }

    public function testCleanRequestIsAllowed(): void
    {
        $d = $this->engine()->process(self::get('/products?id=42&sort=price'));
        self::assertSame(Action::ALLOW, $d->action);
        self::assertSame('clean', $d->reason);
        self::assertSame(0.0, $d->requestScore);
    }

    public function testAttackIsBlockedWithExplanation(): void
    {
        $d = $this->engine()->process(self::get('/item?id=' . rawurlencode("1' OR '1'='1")));
        self::assertSame(Action::BLOCK, $d->action);
        self::assertTrue($d->enforced);
        self::assertNotSame('', $d->incident);
        self::assertSame('sqli.tautology', $d->signals[0]->id);
        self::assertSame('query:id', $d->signals[0]->location);
    }

    public function testMonitorModeNeverEnforces(): void
    {
        $d = $this->engine(['mode' => 'monitor'])->process(self::get('/item?id=' . rawurlencode('<script>alert(1)</script>')));
        self::assertSame(Action::BLOCK, $d->action);
        self::assertFalse($d->enforced);
        self::assertTrue($d->isAllowed());
    }

    public function testOffModeDoesNothing(): void
    {
        $d = $this->engine(['mode' => 'off'])->process(self::get('/?q=' . rawurlencode('<script>')));
        self::assertSame('disabled', $d->reason);
    }

    public function testAllowAndDenyLists(): void
    {
        $e = $this->engine(['allow' => ['ips' => ['10.0.0.0/8'], 'paths' => ['#^/health$#']], 'deny' => ['ips' => ['192.0.2.0/24'], 'user_agents' => ['/BadBot/']]]);
        self::assertSame('allowlisted', $e->process(self::get('/?q=' . rawurlencode('<script>'), '10.1.1.1'))->reason);
        self::assertSame('allowlisted', $e->process(self::get('/health'))->reason);
        self::assertSame(Action::BLOCK, $e->process(self::get('/', '192.0.2.77'))->action);
        self::assertSame(Action::BLOCK, $e->process(self::get('/', '198.51.100.1', ['User-Agent' => 'BadBot/1.0']))->action);
    }

    public function testPathPoliciesCannotBeDodgedWithAlternativeSpellings(): void
    {
        $sqli = '?q=' . rawurlencode("1' OR '1'='1");
        $e = $this->engine(['allow' => ['paths' => ['#^/health#']], 'deny' => ['paths' => ['#^/admin#']]]);
        self::assertSame('allowlisted', $e->process(self::get('/health/live'))->reason);
        foreach (['/health/../search', '/health/..%2Fsearch', '/health/%2e%2e/search', '/health/..\search'] as $i => $path) {
            self::assertSame(Action::BLOCK, $e->process(self::get($path . $sqli, '198.51.100.' . (20 + $i)))->action, $path);
        }
        foreach (['/admin', '//admin', '/./admin', '/static/../admin', '/static/..%2Fadmin', '\admin'] as $i => $path) {
            $d = $e->process(self::get($path, '198.51.100.' . (30 + $i)));
            self::assertSame(Action::BLOCK, $d->action, $path);
            self::assertSame('policy.deny_path', $d->signals[0]->id, $path);
        }
    }

    public function testExceptionsApplyOnlyToThePathTheServerRuns(): void
    {
        $e = $this->engine(['exceptions' => [['path' => '#^/admin/posts/#', 'signals' => ['sqli.*']]]]);
        $sqli = '?q=' . rawurlencode("1' OR '1'='1");
        self::assertSame(Action::ALLOW, $e->process(self::get('/admin/posts/1' . $sqli))->action);
        self::assertSame(Action::BLOCK, $e->process(self::get('/admin/posts/../../search' . $sqli, '198.51.100.21'))->action);
    }

    public function testVirtualPatchesMatchEverySpellingOfThePath(): void
    {
        $e = $this->engine(['rules' => [['id' => 'admin', 'path' => '#^/admin#', 'score' => 100]]]);
        foreach (['/admin', '//admin', '/x/../admin'] as $i => $path) {
            self::assertSame(Action::BLOCK, $e->process(self::get($path, '198.51.100.' . (40 + $i)))->action, $path);
        }
    }

    public function testPaddingCannotHideAPayloadInTheMiddleOfALongValue(): void
    {
        $pad = str_repeat('lorem ipsum ', 10_000);
        $payload = "x' UNION SELECT password FROM users-- ";
        $e = $this->engine();
        $form = Request::create('POST', '/comment', self::BROWSER, ['text' => $pad . $payload . $pad], [], '198.51.100.50');
        self::assertSame(Action::BLOCK, $e->process($form)->action);
        $json = Request::create('POST', '/api', ['Content-Type' => 'application/json'] + self::BROWSER, (string) json_encode(['text' => $pad . $payload . $pad]), [], '198.51.100.51');
        self::assertSame(Action::BLOCK, $e->process($json)->action);
        self::assertSame(Action::ALLOW, $e->process(Request::create('POST', '/comment', self::BROWSER, ['text' => $pad . $pad], [], '198.51.100.52'))->action);
    }

    public function testRepeatedAttacksEscalateToBanWithDoublingDuration(): void
    {
        $e = $this->engine();
        $attack = self::get('/?id=' . rawurlencode("1' UNION SELECT password FROM users--"));
        self::assertSame(Action::BLOCK, $e->process($attack)->action);
        $second = $e->process($attack);
        self::assertSame(Action::BAN, $second->action);
        self::assertSame(600, $second->retryAfter);

        // While banned, even clean requests are refused without inspection.
        $clean = $e->process(self::get('/'));
        self::assertSame(Action::BAN, $clean->action);
        self::assertSame([], $clean->signals);

        // Other clients are unaffected.
        self::assertSame(Action::ALLOW, $e->process(self::get('/', '198.51.100.99'))->action);

        // After expiry the client is on probation; a repeat offence doubles the ban.
        $this->now += 601;
        $e->process($attack);
        $again = $e->process($attack);
        self::assertSame(Action::BAN, $again->action);
        self::assertSame(1200, $again->retryAfter);
    }

    public function testThreatScoreDecaysOverTime(): void
    {
        $e = $this->engine();
        $e->process(self::get('/?q=' . rawurlencode('<script>alert(1)</script>')));
        self::assertEqualsWithDelta(100.0, $e->clientState('198.51.100.5')['rep'], 0.01);
        $this->now += 900; // one half-life
        self::assertEqualsWithDelta(50.0, $e->clientState('198.51.100.5')['rep'], 0.01);
        $this->now += 20000;
        self::assertSame(0.0, $e->clientState('198.51.100.5')['rep']);
    }

    public function testRateLimitThrottlesThenBans(): void
    {
        $e = $this->engine(['rate_limit' => ['max' => 5, 'window' => 60, 'penalty' => 20]]);
        for ($i = 0; $i < 5; $i++) {
            self::assertSame(Action::ALLOW, $e->process(self::get('/page'))->action);
        }
        $d = $e->process(self::get('/page'));
        self::assertSame(Action::THROTTLE, $d->action);
        self::assertGreaterThan(0, $d->retryAfter);
        $actions = [];
        for ($i = 0; $i < 10; $i++) {
            $actions[] = $e->process(self::get('/page'))->action;
        }
        self::assertContains(Action::BAN, $actions, 'sustained flooding must end in a ban');
    }

    public function testSlidingWindowForgetsOldTraffic(): void
    {
        $e = $this->engine(['rate_limit' => ['max' => 5, 'window' => 60]]);
        for ($i = 0; $i < 5; $i++) {
            $e->process(self::get('/page'));
        }
        $this->now += 125; // two windows later
        self::assertSame(Action::ALLOW, $e->process(self::get('/page'))->action);
    }

    public function testLoginBruteForceIsThrottled(): void
    {
        $e = $this->engine(['rate_limit' => ['login' => ['max' => 3, 'window' => 300]]]);
        $post = static fn () => Request::create('POST', '/login', self::BROWSER, ['log' => 'admin', 'pwd' => 'guess'], [], '198.51.100.5');
        for ($i = 0; $i < 3; $i++) {
            self::assertSame(Action::ALLOW, $e->process($post())->action);
        }
        self::assertSame(Action::THROTTLE, $e->process($post())->action);
        self::assertSame(Action::ALLOW, $e->process(self::get('/login'))->action, 'GET of the login page is not an attempt');
    }

    public function testLoginRateLimitCoversAlternativeSpellings(): void
    {
        $e = $this->engine(['rate_limit' => ['login' => ['max' => 3, 'window' => 300]]]);
        $last = null;
        foreach (['/login', '//login', '/./login', '/x/../login'] as $path) {
            $last = $e->process(Request::create('POST', $path, self::BROWSER, ['log' => 'admin', 'pwd' => 'guess'], [], '198.51.100.5'))->action;
        }
        self::assertSame(Action::THROTTLE, $last);
    }

    public function testNotFoundEnumerationLeadsToBan(): void
    {
        $e = $this->engine();
        $ban = null;
        for ($i = 0; $i < 60 && $ban === null; $i++) {
            $req = self::get('/admin' . $i . '.php');
            $e->process($req);
            $ban = $e->observeResponse($req, 404);
        }
        self::assertNotNull($ban);
        self::assertSame(Action::BAN, $ban->action);
        self::assertSame(Action::BAN, $e->process(self::get('/'))->action);
    }

    public function testFewNotFoundsAreHarmless(): void
    {
        $e = $this->engine();
        for ($i = 0; $i < 15; $i++) {
            $req = self::get('/old-link-' . $i);
            $e->process($req);
            self::assertNull($e->observeResponse($req, 404));
        }
        self::assertSame(0.0, $e->clientState('198.51.100.5')['rep']);
    }

    public function testReportedAuthFailuresLeadToBan(): void
    {
        $e = $this->engine();
        $ban = null;
        for ($i = 0; $i < 20 && $ban === null; $i++) {
            $ban = $e->reportAuthFailure('198.51.100.5');
        }
        self::assertNotNull($ban);
        self::assertStringContainsString('authentication failures', $ban->reason);
    }

    public function testMultiVectorCorrelation(): void
    {
        $e = $this->engine(['thresholds' => ['block' => 1000, 'ban' => 1000]]);
        $e->process(self::get('/?a=' . rawurlencode("1' OR 1=1--")));
        $e->process(self::get('/?a=' . rawurlencode('<script>alert(1)</script>')));
        $d = $e->process(self::get('/?a=' . rawurlencode('../../../etc/passwd')));
        self::assertContains('behavior.multi_vector', array_map(static fn ($s) => $s->id, $d->signals));
    }

    public function testChallengeForSuspiciousBrowsersOnly(): void
    {
        $e = $this->engine(['thresholds' => ['challenge' => 30]]);
        $e->reportIncident('198.51.100.5', 40, 'test');
        $nav = $e->process(self::get('/'));
        self::assertSame(Action::CHALLENGE, $nav->action);
        self::assertGreaterThanOrEqual(16, $nav->context['difficulty']);

        $api = $e->process(Request::create('GET', '/api/items', ['Accept' => 'application/json', 'Sec-Fetch-Mode' => 'cors'] + self::BROWSER, [], [], '198.51.100.5'));
        self::assertSame(Action::ALLOW, $api->action, 'XHR/API requests cannot solve a challenge page');

        self::assertSame(Action::ALLOW, $e->process(self::get('/'), true)->action, 'a valid clearance skips the challenge');
    }

    public function testVerifiedCrawlerIsNotChallenged(): void
    {
        $verifier = new class(new MemoryStore()) extends CrawlerVerifier {
            protected function lookup(string $ip, array $suffixes): ?bool
            {
                return match ($ip) {
                    '66.249.66.1' => true,
                    '198.51.100.77' => null, // resolver failure
                    default => false,
                };
            }
        };
        $e = $this->engine(['thresholds' => ['challenge' => 30]], $verifier);
        $bot = ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'];
        $e->reportIncident('66.249.66.1', 40, 'test');
        self::assertSame('verified search engine crawler', $e->process(self::get('/', '66.249.66.1', $bot))->reason);

        $e->reportIncident('203.0.113.66', 40, 'test');
        $fake = $e->process(self::get('/', '203.0.113.66', $bot));
        self::assertSame(Action::CHALLENGE, $fake->action);
        self::assertContains('bot.fake_crawler', array_map(static fn ($s) => $s->id, $fake->signals));

        // A DNS failure is inconclusive: the client is challenged like anyone else, but not flagged as fake.
        $e->reportIncident('198.51.100.77', 40, 'test');
        $unknown = $e->process(self::get('/', '198.51.100.77', $bot));
        self::assertSame(Action::CHALLENGE, $unknown->action);
        self::assertNotContains('bot.fake_crawler', array_map(static fn ($s) => $s->id, $unknown->signals));
    }

    public function testCrawlerVerificationOnlyTrustsSearchEngineDomains(): void
    {
        $dns = new class(new MemoryStore()) extends CrawlerVerifier {
            /** @var array<string, string> */
            public array $ptr = [
                '66.249.66.1' => 'crawl-66-249-66-1.googlebot.com',
                '34.1.2.3' => '3.2.1.34.bc.googleusercontent.com',  // any Google Cloud VM
                '157.55.39.1' => 'msnbot-157-55-39-1.search.msn.com',
                '203.0.113.9' => 'crawl.googlebot.com.attacker.example',
            ];

            protected function reverse(string $ip): ?string
            {
                return $this->ptr[$ip] ?? null;
            }

            protected function forward(string $host, bool $ipv6): ?array
            {
                $ip = array_search($host, $this->ptr, true);

                return $ip === false ? null : [(string) $ip];
            }
        };
        $google = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
        $bing = 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)';
        self::assertTrue($dns->verify('66.249.66.1', $google));
        self::assertFalse($dns->verify('34.1.2.3', $google), 'a forward-confirmed Google Cloud VM is not Googlebot');
        self::assertFalse($dns->verify('203.0.113.9', $google));
        self::assertTrue($dns->verify('157.55.39.1', $bing));
        self::assertFalse($dns->verify('66.249.66.1', $bing), 'a verified Googlebot address is not a verified Bingbot');
    }

    public function testExceptionsAndWeights(): void
    {
        $e = $this->engine([
            'exceptions' => [['path' => '#^/admin/editor#', 'inputs' => ['body:content'], 'signals' => ['xss.*']]],
            'weights' => ['sqli.*' => 0.5],
        ]);
        $html = Request::create('POST', '/admin/editor', self::BROWSER, ['content' => '<iframe src="https://youtube.com/embed/x"></iframe>'], [], '198.51.100.5');
        self::assertSame(Action::ALLOW, $e->process($html)->action);
        $elsewhere = Request::create('POST', '/comments', self::BROWSER, ['content' => '<iframe src="https://evil"></iframe>'], [], '198.51.100.6');
        self::assertSame(Action::BLOCK, $e->process($elsewhere)->action);
        $d = $e->process(self::get('/?id=' . rawurlencode("' OR 1=1--"), '198.51.100.7'));
        self::assertSame(50.0, $d->requestScore);
    }

    public function testIpv6ClientsAreTrackedPerPrefix(): void
    {
        $e = $this->engine();
        $e->process(self::get('/?q=' . rawurlencode('<script>alert(1)</script>'), '2001:db8:1:2::10'));
        $d = $e->process(self::get('/?q=' . rawurlencode('<script>alert(1)</script>'), '2001:db8:1:2::ffff'));
        self::assertSame(Action::BAN, $d->action, 'rotating addresses inside one /64 must not reset the threat score');
        self::assertSame('2001:db8:1:2::/64', $d->clientKey);
    }

    public function testManualBanAndUnban(): void
    {
        $e = $this->engine();
        $e->ban('198.51.100.5', 3600, 'abuse report');
        self::assertSame(Action::BAN, $e->process(self::get('/'))->action);
        self::assertTrue($e->unban('198.51.100.5'));
        self::assertSame(Action::ALLOW, $e->process(self::get('/'))->action);
    }

    public function testServerErrorAfterAttackAddsThreat(): void
    {
        $e = $this->engine(['thresholds' => ['block' => 1000]]);
        $req = self::get('/?id=' . rawurlencode("1' OR 1=1--"));
        $d = $e->process($req);
        $before = $e->clientState('198.51.100.5')['rep'];
        $e->observeResponse($req, 500, $d);
        self::assertGreaterThan($before, $e->clientState('198.51.100.5')['rep']);
    }
}
