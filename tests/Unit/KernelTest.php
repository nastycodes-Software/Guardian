<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit;

use Guardian\Config;
use Guardian\Decision\Action;
use Guardian\Guardian;
use Guardian\Http\Request;
use Guardian\Http\Responder;
use Guardian\Storage\MemoryStore;
use PHPUnit\Framework\TestCase;

/**
 * The framework-adapter path: Guardian::create() + handle() + observe(), without globals.
 */
final class KernelTest extends TestCase
{
    private const BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept' => 'text/html,application/xhtml+xml',
        'Accept-Language' => 'en',
        'Accept-Encoding' => 'gzip',
        'Sec-Fetch-Mode' => 'navigate',
    ];

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/guardian-kernel-' . bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        if (!is_dir($this->dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
        }
        rmdir($this->dir);
    }

    /** @param array<string, mixed> $overrides */
    private function guardian(array $overrides = []): Guardian
    {
        $config = new Config(array_replace_recursive(['storage' => ['path' => $this->dir, 'driver' => 'memory'], 'challenge' => ['difficulty' => 8]], $overrides));

        return Guardian::create($config, new MemoryStore());
    }

    public function testCleanRequestPassesAndAttackIsAnswered(): void
    {
        $g = $this->guardian();
        self::assertNull($g->handle(Request::create('GET', '/products?q=rock+%26+roll', self::BROWSER, [], [], '198.51.100.10')));
        self::assertSame(Action::ALLOW, $g->decision()?->action);

        $response = $g->handle(Request::create('GET', "/products?id=1' OR '1'='1", self::BROWSER, [], [], '198.51.100.10'));
        self::assertNotNull($response);
        self::assertSame(403, $response->status);
        self::assertStringContainsString($g->decision()->incident, $response->body, 'the block page shows the incident id');

        $json = $g->handle(Request::create('GET', '/api?q=<script>alert(1)</script>', ['Accept' => 'application/json'] + self::BROWSER, [], [], '198.51.100.11'));
        self::assertNotNull($json);
        self::assertSame('request_blocked', json_decode($json->body, true)['error']);
    }

    public function testMonitorModeNeverInterferesButStillDecides(): void
    {
        $g = $this->guardian(['mode' => 'monitor']);
        self::assertNull($g->handle(Request::create('GET', "/?id=1 UNION SELECT password FROM users", self::BROWSER, [], [], '198.51.100.12')));
        self::assertSame(Action::BLOCK, $g->decision()?->action);
        self::assertFalse($g->decision()->enforced);
    }

    public function testObserveCorrelatesResponseStatus(): void
    {
        $g = $this->guardian();
        $ua = ['User-Agent' => 'python-requests/2.31', 'Accept' => '*/*'];
        $banned = false;
        for ($i = 0; $i < 60 && !$banned; $i++) {
            $request = Request::create('GET', '/missing-' . $i, $ua, [], [], '198.51.100.13');
            $response = $g->handle($request);
            if ($response !== null) {
                $banned = $g->decision()?->action === Action::BAN;
                continue;
            }
            $g->observe($request, 404); // the application answered 404
        }
        self::assertTrue($banned, 'a stream of 404s reported through observe() ends in a ban');
        self::assertNotNull($g->engine()->clientState('198.51.100.13')['ban'] ?? null);
    }

    public function testChallengeRoundTripThroughHandle(): void
    {
        $g = $this->guardian();
        $ip = '198.51.100.14';
        $g->engine()->reportIncident($ip, 65, 'test');

        $page = $g->handle(Request::create('GET', '/', self::BROWSER, [], [], $ip));
        self::assertNotNull($page);
        self::assertSame(Action::CHALLENGE, $g->decision()?->action);
        self::assertSame(1, preg_match('/var T="([^"]+)",D=(\d+)/', $page->body, $m), 'challenge page embeds token and difficulty');
        [, $token, $bits] = $m;
        $nonce = \Guardian\Challenge\ProofOfWork::solve($token, (int) $bits);
        self::assertNotNull($nonce);

        $accepted = $g->handle(Request::create('POST', '/', [Responder::SOLUTION_HEADER => $token . '|' . $nonce] + self::BROWSER, [], [], $ip));
        self::assertNotNull($accepted);
        self::assertSame(204, $accepted->status);
        self::assertSame(1, preg_match('/^__guardian_clearance=([^;]+)/', $accepted->headers['Set-Cookie'], $c));

        self::assertNull($g->handle(Request::create('GET', '/', self::BROWSER, [], ['__guardian_clearance' => $c[1]], $ip)), 'clearance grants access');

        $forged = $g->handle(Request::create('POST', '/', [Responder::SOLUTION_HEADER => $token . '|wrong'] + self::BROWSER, [], [], $ip));
        self::assertSame(403, $forged?->status);
    }

    public function testSolutionCannotBeReplayed(): void
    {
        $g = $this->guardian();
        $ip = '198.51.100.15';
        $g->engine()->reportIncident($ip, 140, 'test');
        [$token, $nonce] = $this->solveChallenge($g, $ip);
        $submit = fn () => $g->handle(Request::create('POST', '/', [Responder::SOLUTION_HEADER => $token . '|' . $nonce] + self::BROWSER, [], [], $ip));

        self::assertSame(204, $submit()?->status);
        $afterFirst = (float) $g->engine()->clientState($ip)['rep'];
        for ($i = 0; $i < 5; $i++) {
            self::assertSame(403, $submit()?->status, 'a spent solution must not mint another clearance');
        }
        self::assertGreaterThanOrEqual($afterFirst, (float) $g->engine()->clientState($ip)['rep'], 'replays must not halve the threat score again');
    }

    public function testSolutionSubmissionRespectsBansAndDenyLists(): void
    {
        $g = $this->guardian(['deny' => ['ips' => ['192.0.2.0/24']]]);
        $ip = '198.51.100.16';
        $g->engine()->reportIncident($ip, 65, 'test');
        [$token, $nonce] = $this->solveChallenge($g, $ip);
        $g->engine()->ban($ip, 600, 'test ban');

        $banned = $g->handle(Request::create('POST', '/', [Responder::SOLUTION_HEADER => $token . '|' . $nonce] + self::BROWSER, [], [], $ip));
        self::assertSame(403, $banned?->status);
        self::assertSame(Action::BAN, $g->decision()?->action);
        self::assertArrayNotHasKey('Set-Cookie', $banned->headers);

        $denied = $g->handle(Request::create('POST', '/', [Responder::SOLUTION_HEADER => 'x|y'] + self::BROWSER, [], [], '192.0.2.5'));
        self::assertSame(Action::BLOCK, $g->decision()?->action);
        self::assertArrayNotHasKey('Set-Cookie', $denied?->headers ?? []);
    }

    /** @return array{string, string} */
    private function solveChallenge(Guardian $g, string $ip): array
    {
        $page = $g->handle(Request::create('GET', '/', self::BROWSER, [], [], $ip));
        self::assertSame(Action::CHALLENGE, $g->decision()?->action);
        self::assertSame(1, preg_match('/var T="([^"]+)",D=(\d+)/', (string) $page?->body, $m));
        $nonce = \Guardian\Challenge\ProofOfWork::solve($m[1], (int) $m[2]);
        self::assertNotNull($nonce);

        return [$m[1], $nonce];
    }
}
