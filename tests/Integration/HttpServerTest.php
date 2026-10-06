<?php

declare(strict_types=1);

namespace Guardian\Tests\Integration;

use Guardian\Challenge\ProofOfWork;
use PHPUnit\Framework\TestCase;

/**
 * End-to-end: a real PHP web server runs an unmodified fixture application with Guardian
 * enabled through auto_prepend_file, exactly as in a production installation.
 *
 * The server sees every request from 127.0.0.1, so the fixture configuration trusts that
 * address as a proxy and each test impersonates a distinct client via X-Forwarded-For.
 */
final class HttpServerTest extends TestCase
{
    private const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    /** @var resource|null */
    private static $process = null;
    private static int $port;
    private static string $storage;
    private static int $client = 0;

    public static function setUpBeforeClass(): void
    {
        if (!function_exists('proc_open') || !function_exists('curl_init')) {
            self::markTestSkipped('proc_open and ext-curl are required');
        }
        $root = dirname(__DIR__, 2);
        self::$storage = sys_get_temp_dir() . '/guardian-it-' . bin2hex(random_bytes(4));
        mkdir(self::$storage, 0700, true);
        $config = self::$storage . '/config.php';
        file_put_contents($config, '<?php return ' . var_export([
            'mode' => 'protect',
            'trusted_proxies' => ['127.0.0.1', '::1'],
            'storage' => ['driver' => 'auto', 'path' => self::$storage . '/var'],
            'rate_limit' => ['max' => 60, 'window' => 60],
            'challenge' => ['difficulty' => 10, 'verify_crawlers' => false],
            'thresholds' => ['challenge' => 60],
        ], true) . ';');

        $sock = stream_socket_server('tcp://127.0.0.1:0');
        self::$port = (int) substr(strrchr((string) stream_socket_get_name($sock, false), ':'), 1);
        fclose($sock);

        $cmd = [PHP_BINARY, '-d', 'auto_prepend_file=' . $root . '/guardian.php', '-d', 'display_errors=stderr', '-S', '127.0.0.1:' . self::$port, '-t', __DIR__ . '/fixture/public'];
        $env = getenv() + ['GUARDIAN_CONFIG' => $config];
        $env['GUARDIAN_CONFIG'] = $config;
        self::$process = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['file', self::$storage . '/server.log', 'a'], 2 => ['file', self::$storage . '/server.log', 'a']], $pipes, null, $env);
        for ($i = 0; $i < 100; $i++) {
            $fp = @fsockopen('127.0.0.1', self::$port, $errno, $errstr, 0.1);
            if ($fp !== false) {
                fclose($fp);

                return;
            }
            usleep(50_000);
        }
        self::fail('PHP built-in server did not start');
    }

    public static function tearDownAfterClass(): void
    {
        if (is_resource(self::$process)) {
            proc_terminate(self::$process);
            proc_close(self::$process);
        }
        $log = @file_get_contents(self::$storage . '/server.log');
        if (is_string($log) && preg_match('/(Fatal error|Warning|Deprecated|Notice):.*/', $log, $m)) {
            fwrite(STDERR, "\nServer log contained: {$m[0]}\n");
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::$storage, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir(self::$storage);
    }

    private static function newClient(): string
    {
        self::$client++;

        return '198.51.100.' . self::$client;
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private static function http(string $method, string $uri, string $client, array $headers = [], ?string $body = null): array
    {
        $ch = curl_init('http://127.0.0.1:' . self::$port . $uri);
        $h = ['X-Forwarded-For: ' . $client, 'User-Agent: ' . self::UA, 'Accept: text/html,*/*;q=0.8', 'Accept-Language: en', 'Accept-Encoding: gzip'];
        foreach ($headers as $k => $v) {
            $h = array_values(array_filter($h, static fn ($line) => stripos($line, $k . ':') !== 0));
            $h[] = $k . ': ' . $v;
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $h,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_ENCODING => '',
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $raw = (string) curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $size = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $headers = [];
        foreach (explode("\r\n", substr($raw, 0, $size)) as $line) {
            if (str_contains($line, ':')) {
                [$k, $v] = explode(':', $line, 2);
                $headers[strtolower(trim($k))] = trim($v);
            }
        }

        return ['status' => $status, 'headers' => $headers, 'body' => substr($raw, $size)];
    }

    public function testCleanRequestReachesTheApplicationWithHardenedHeaders(): void
    {
        $r = self::http('GET', '/?q=red+shoes', self::newClient());
        self::assertSame(200, $r['status']);
        self::assertSame('Welcome to the shop. q=red shoes', $r['body']);
        self::assertSame('nosniff', $r['headers']['x-content-type-options'] ?? null);
        self::assertSame('SAMEORIGIN', $r['headers']['x-frame-options'] ?? null);
        self::assertArrayNotHasKey('x-powered-by', $r['headers']);
        self::assertSame('allow', self::http('GET', '/decision', self::newClient())['body']);
    }

    public function testSqlInjectionIsBlockedBeforeTheApplication(): void
    {
        $r = self::http('GET', '/?q=' . rawurlencode("1' UNION SELECT password FROM users--"), self::newClient());
        self::assertSame(403, $r['status']);
        self::assertStringContainsString('Request blocked', $r['body']);
        self::assertStringNotContainsString('Welcome', $r['body']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{12}$/', $r['headers']['x-guardian-incident'] ?? '');
        self::assertStringContainsString($r['headers']['x-guardian-incident'], $r['body']);
        self::assertSame('no-store, no-cache, must-revalidate, max-age=0', $r['headers']['cache-control'] ?? null);
    }

    public function testFormAndJsonBodiesAreInspected(): void
    {
        $form = self::http('POST', '/comment', self::newClient(), ['Content-Type' => 'application/x-www-form-urlencoded'], 'text=' . rawurlencode('<img src=x onerror=alert(1)>'));
        self::assertSame(403, $form['status']);

        $ok = self::http('POST', '/comment', self::newClient(), ['Content-Type' => 'application/x-www-form-urlencoded'], 'text=' . rawurlencode("Great shop! I'd buy again & again."));
        self::assertSame(200, $ok['status']);

        $json = self::http('POST', '/api/echo', self::newClient(), ['Content-Type' => 'application/json', 'Accept' => 'application/json'], '{"user":{"name":"x","$where":"sleep(1000)"}}');
        self::assertSame(403, $json['status']);
        self::assertSame('request_blocked', json_decode($json['body'], true)['error'] ?? null, 'API clients get JSON errors');

        $jsonOk = self::http('POST', '/api/echo', self::newClient(), ['Content-Type' => 'application/json', 'Accept' => 'application/json'], '{"note":"Leave it at the door, please"}');
        self::assertSame(200, $jsonOk['status']);
        self::assertSame('Leave it at the door, please', json_decode($jsonOk['body'], true)['received']['note'] ?? null, 'the application can still read php://input');
    }

    public function testScannerIsBlockedAndRepeatOffenderBanned(): void
    {
        $client = self::newClient();
        self::assertSame(403, self::http('GET', '/', $client, ['User-Agent' => 'sqlmap/1.7.2#stable (https://sqlmap.org)'])['status']);
        $second = self::http('GET', '/?id=' . rawurlencode('../../../etc/passwd'), $client);
        self::assertSame(403, $second['status']);
        $clean = self::http('GET', '/', $client);
        self::assertSame(403, $clean['status'], 'banned client is refused even for clean requests');
        self::assertStringContainsString('temporarily restricted', $clean['body']);
        self::assertGreaterThan(0, (int) ($clean['headers']['retry-after'] ?? 0));
        self::assertSame(200, self::http('GET', '/', self::newClient())['status'], 'other clients are unaffected');
    }

    public function testNotFoundEnumerationIsDetectedFromResponseStatus(): void
    {
        $client = self::newClient();
        $statuses = [];
        // Default tolerance: 20 not-found responses per half-life, then +8 threat each (ban at 150).
        for ($i = 0; $i < 45; $i++) {
            // A scripted scanner (not a browser), so it cannot be offered a challenge instead.
            $statuses[] = self::http('GET', '/page-' . $i . '.html', $client, ['Accept' => '*/*', 'User-Agent' => 'python-requests/2.31'])['status'];
        }
        self::assertSame(404, $statuses[0]);
        self::assertContains(403, $statuses, 'a client producing a stream of 404s ends up banned');

        // A browser doing the same is stopped earlier by the proof-of-work challenge.
        $browser = self::newClient();
        $seen = [];
        for ($i = 0; $i < 35; $i++) {
            $seen[] = self::http('GET', '/old-' . $i, $browser)['status'];
        }
        self::assertContains(429, $seen);
    }

    public function testRateLimit(): void
    {
        $client = self::newClient();
        $statuses = [];
        for ($i = 0; $i < 64; $i++) {
            $statuses[] = self::http('GET', '/', $client, ['Accept' => 'application/json'])['status'];
        }
        self::assertSame(200, $statuses[0]);
        self::assertContains(429, $statuses);
    }

    public function testFailedLoginsReportedByTheApplicationLeadToBan(): void
    {
        $client = self::newClient();
        $last = null;
        for ($i = 0; $i < 9; $i++) {
            $last = self::http('POST', '/login', $client, ['Content-Type' => 'application/x-www-form-urlencoded'], 'user=admin&password=guess' . $i);
        }
        self::assertSame(403, $last['status'] ?? null, 'credential guessing must end in a ban');
    }

    public function testProofOfWorkChallengeFlow(): void
    {
        $client = self::newClient();
        // The application flags the client (e.g. honeypot field) => threat score over the challenge threshold.
        self::assertSame(200, self::http('GET', '/honeypot', $client)['status']);

        $page = self::http('GET', '/', $client);
        self::assertSame(429, $page['status']);
        self::assertStringContainsString('Checking your browser', $page['body']);
        self::assertStringContainsString("script-src 'nonce-", $page['headers']['content-security-policy'] ?? '');
        self::assertMatchesRegularExpression('/var T="([^"]+)",D=(\d+)/', $page['body']);
        preg_match('/var T="([^"]+)",D=(\d+)/', $page['body'], $m);
        $token = stripcslashes($m[1]);
        $nonce = ProofOfWork::solve($token, (int) $m[2]);
        self::assertNotNull($nonce);

        $wrong = self::http('POST', '/', $client, ['X-Guardian-Solution' => $token . '|zzzz-invalid']);
        self::assertSame(403, $wrong['status']);

        $ok = self::http('POST', '/', $client, ['X-Guardian-Solution' => $token . '|' . $nonce]);
        self::assertSame(204, $ok['status']);
        self::assertMatchesRegularExpression('/^__guardian_clearance=[^;]+; Max-Age=\d+; Path=\/; HttpOnly; SameSite=Lax$/', $ok['headers']['set-cookie'] ?? '');
        $cookie = explode(';', $ok['headers']['set-cookie'])[0];

        $after = self::http('GET', '/', $client, ['Cookie' => $cookie]);
        self::assertSame(200, $after['status'], 'a solved challenge grants access');

        // Solving halves the threat score; flag the client again to test the clearance binding.
        self::http('GET', '/honeypot', $client, ['Cookie' => $cookie]);
        self::assertSame(200, self::http('GET', '/', $client, ['Cookie' => $cookie])['status'], 'clearance still valid');
        self::assertSame(429, self::http('GET', '/', $client, ['Cookie' => $cookie, 'User-Agent' => 'Other/1.0 Mozilla/5.0'])['status'], 'clearance is bound to the user agent');
    }

    public function testEventsAreLogged(): void
    {
        self::http('GET', '/?q=' . rawurlencode('<script>alert(1)</script>'), self::newClient());
        $files = glob(self::$storage . '/var/log/guardian-*.log.php') ?: [];
        self::assertNotEmpty($files);
        $content = (string) file_get_contents($files[0]);
        self::assertStringStartsWith('<?php exit; ?>', $content);
        self::assertStringContainsString('"xss.tag"', $content);
    }
}
