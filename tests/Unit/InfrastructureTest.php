<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit;

use Guardian\Challenge\ProofOfWork;
use Guardian\Config;
use Guardian\Http\ClientIpResolver;
use Guardian\Http\IpUtils;
use Guardian\Http\Request;
use Guardian\Inspection\Normalizer;
use Guardian\Storage\FileStore;
use Guardian\Storage\MemoryStore;
use Guardian\Storage\SqliteStore;
use Guardian\Storage\Store;
use Guardian\Support\Secret;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class InfrastructureTest extends TestCase
{
    private static string $tmp;

    public static function setUpBeforeClass(): void
    {
        self::$tmp = sys_get_temp_dir() . '/guardian-test-' . bin2hex(random_bytes(4));
    }

    public static function tearDownAfterClass(): void
    {
        if (!is_dir(self::$tmp)) {
            return;
        }
        gc_collect_cycles();
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::$tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir(self::$tmp);
    }

    // --- IP handling ----------------------------------------------------------------------

    public function testCidrMatching(): void
    {
        self::assertTrue(IpUtils::inRange('10.1.2.3', '10.0.0.0/8'));
        self::assertFalse(IpUtils::inRange('11.1.2.3', '10.0.0.0/8'));
        self::assertTrue(IpUtils::inRange('192.168.1.77', '192.168.1.64/26'));
        self::assertFalse(IpUtils::inRange('192.168.1.128', '192.168.1.64/26'));
        self::assertTrue(IpUtils::inRange('2001:db8::1', '2001:db8::/32'));
        self::assertFalse(IpUtils::inRange('2001:db9::1', '2001:db8::/32'));
        self::assertTrue(IpUtils::inRange('::ffff:10.0.0.1', '10.0.0.0/8'));
        self::assertTrue(IpUtils::inRange('203.0.113.5', '203.0.113.5'));
        self::assertFalse(IpUtils::inRange('not-an-ip', '0.0.0.0/0'));
        self::assertFalse(IpUtils::inRange('10.0.0.1', '10.0.0.0/33'));
    }

    public function testClientKey(): void
    {
        self::assertSame('203.0.113.5', IpUtils::clientKey('203.0.113.5'));
        self::assertSame('203.0.113.5', IpUtils::clientKey('::ffff:203.0.113.5'));
        self::assertSame('2001:db8:aa:bb::/64', IpUtils::clientKey('2001:db8:aa:bb:1:2:3:4'));
        self::assertSame('2001:db8::/48', IpUtils::clientKey('2001:db8:0:ffff::1', 48));
    }

    public function testForwardedHeadersOnlyFromTrustedProxies(): void
    {
        $spoof = ['x-forwarded-for' => '1.1.1.1'];
        self::assertSame('203.0.113.9', (new ClientIpResolver())->resolve('203.0.113.9', $spoof), 'untrusted peers cannot spoof their address');

        $r = new ClientIpResolver(['10.0.0.0/8']);
        self::assertSame('198.51.100.7', $r->resolve('10.0.0.2', ['x-forwarded-for' => '6.6.6.6, 198.51.100.7, 10.0.0.5']), 'right-most untrusted hop wins');
        self::assertSame('198.51.100.7', $r->resolve('10.0.0.2', ['x-forwarded-for' => '198.51.100.7:4433']));
        self::assertSame('10.0.0.2', $r->resolve('10.0.0.2', ['x-forwarded-for' => 'garbage']));
        self::assertSame('2001:db8::5', $r->resolve('10.0.0.2', ['forwarded' => 'for="[2001:db8::5]:443";proto=https']));

        $cf = new ClientIpResolver(['10.0.0.0/8'], 'CF-Connecting-IP');
        self::assertSame('198.51.100.8', $cf->resolve('10.0.0.2', ['cf-connecting-ip' => '198.51.100.8']));
    }

    // --- Request ----------------------------------------------------------------------------

    public function testRequestParsing(): void
    {
        $r = Request::create('post', '/api/x%2Fy?a=1&b[]=2', ['Content-Type' => 'application/json; charset=utf-8', 'Accept' => 'application/json'], '{"k":{"n":"v"}}');
        self::assertSame('POST', $r->method);
        self::assertSame('/api/x/y', $r->path);
        self::assertSame(['a' => '1', 'b' => ['2']], $r->query);
        self::assertSame(['k' => ['n' => 'v']], $r->body);
        self::assertSame('application/json', $r->contentType());
        self::assertTrue($r->wantsJson());
        self::assertFalse($r->isNavigation());
        self::assertTrue(Request::create('GET', '/', ['Accept' => 'text/html'])->isNavigation());
    }

    /** @return iterable<array{string, string}> */
    public static function paths(): iterable
    {
        yield ['/', '/'];
        yield ['', '/'];
        yield ['/a/b', '/a/b'];
        yield ['/a/b/', '/a/b/'];
        yield ['//a///b', '/a/b'];
        yield ['/a/./b', '/a/b'];
        yield ['/a/../b', '/b'];
        yield ['/../../etc/passwd', '/etc/passwd'];
        yield ['/a/b/..', '/a/'];
        yield ['/a/.', '/a/'];
        yield ['/a\..\b', '/b'];
        yield ['/a..b/.c', '/a..b/.c'];
    }

    #[DataProvider('paths')]
    public function testPathNormalization(string $in, string $expected): void
    {
        self::assertSame($expected, Request::normalizePath($in));
    }

    public function testPathMatchingModes(): void
    {
        $r = Request::create('GET', '/public/../admin');
        self::assertSame('/public/../admin', $r->path, 'the client spelling is kept for detectors');
        self::assertSame('/admin', $r->normalizedPath());
        self::assertTrue($r->pathMatches('#^/admin#'));
        self::assertTrue($r->pathMatches('#^/public/#'));
        self::assertFalse($r->pathMatches('#^/public/#', true));
        self::assertTrue(Request::create('GET', '/public/x')->pathMatches('#^/public/#', true));
    }

    public function testFilesNormalization(): void
    {
        $files = Request::normalizeFiles([
            'single' => ['name' => 'a.txt', 'type' => 'text/plain', 'size' => 3, 'tmp_name' => '/tmp/x', 'error' => 0],
            'multi' => ['name' => ['b.jpg', 'c.php'], 'type' => ['image/jpeg', 'x'], 'size' => [1, 2], 'tmp_name' => ['/tmp/y', '/tmp/z'], 'error' => [0, 0]],
            'empty' => ['name' => '', 'type' => '', 'size' => 0, 'tmp_name' => '', 'error' => 4],
        ]);
        self::assertSame(['single', 'multi[0]', 'multi[1]'], array_column($files, 'field'));
        self::assertSame('c.php', $files[2]['name']);
    }

    // --- Normalizer -------------------------------------------------------------------------

    /** @return iterable<string, array{0: string, 1: string}> */
    public static function encodings(): iterable
    {
        yield 'double url' => ['%253Cscript%253E', '<script>'];
        yield 'iis unicode' => ['%u003cscript%u003e', '<script>'];
        yield 'html entities' => ['&lt;script&gt;', '<script>'];
        yield 'numeric entities no semicolon' => ['&#60&#x73;cript', '<script'];
        yield 'js escapes' => ['\\u003cscript\\x3e', '<script>'];
        yield 'full width' => ['＜script＞', '<script>'];
        yield 'nul bytes' => ["<scr\0ipt>", '<script>'];
        yield 'overlong utf8' => ["..\xC0\xAF..\xC0\xAFetc", '../../etc'];
    }

    #[DataProvider('encodings')]
    public function testNormalizerDecodesEvasions(string $in, string $expected): void
    {
        self::assertSame($expected, Normalizer::decode($in));
    }

    public function testNormalizerLeavesPlainTextAlone(): void
    {
        self::assertSame(['50% off & more'], Normalizer::variants('50% off & more'));
    }

    // --- Stores -------------------------------------------------------------------------------

    /** @return iterable<string, array{0: string}> */
    public static function stores(): iterable
    {
        yield 'memory' => ['memory'];
        yield 'file' => ['file'];
        if (extension_loaded('pdo_sqlite')) {
            yield 'sqlite' => ['sqlite'];
        }
    }

    private function makeStore(string $kind): Store
    {
        return match ($kind) {
            'memory' => new MemoryStore(),
            'file' => new FileStore(self::$tmp . '/file-' . bin2hex(random_bytes(3))),
            'sqlite' => new SqliteStore(self::$tmp . '/db-' . bin2hex(random_bytes(3)) . '.sqlite'),
        };
    }

    #[DataProvider('stores')]
    public function testStoreContract(string $kind): void
    {
        $s = $this->makeStore($kind);
        self::assertNull($s->get('c:a'));
        $s->set('c:a', ['n' => 1], 60);
        self::assertSame(['n' => 1], $s->get('c:a'));
        $new = $s->update('c:a', static fn (?array $v) => ['n' => ($v['n'] ?? 0) + 1], 60);
        self::assertSame(['n' => 2], $new);
        $s->update('c:b', static fn (?array $v) => ['fresh' => $v === null], static fn (array $v): int => 60);
        self::assertSame(['fresh' => true], $s->get('c:b'));
        $s->set('x:other', ['z' => 1], 60);
        $scanned = iterator_to_array($s->scan('c:'));
        ksort($scanned);
        self::assertSame(['c:a' => ['n' => 2], 'c:b' => ['fresh' => true]], $scanned);
        $s->update('c:b', static fn () => null, 60);
        self::assertNull($s->get('c:b'));
        $s->delete('c:a');
        self::assertNull($s->get('c:a'));
    }

    public function testFileStoreIsNotDownloadable(): void
    {
        $dir = self::$tmp . '/dl';
        (new FileStore($dir))->set('c:1.2.3.4', ['secret' => 'x'], 60);
        $files = glob($dir . '/*/*.php');
        self::assertCount(1, $files);
        self::assertStringStartsWith('<?php exit; ?>', (string) file_get_contents($files[0]));
        self::assertFileExists($dir . '/.htaccess');
    }

    public function testExpiredRecordsArePurged(): void
    {
        $s = new FileStore(self::$tmp . '/purge');
        $s->set('c:old', ['x' => 1], 1);
        $s->set('c:new', ['x' => 1], 600);
        usleep(1_100_000);
        self::assertNull($s->get('c:old'));
        self::assertSame(1, $s->purge());
        self::assertNotNull($s->get('c:new'));
    }

    // --- Proof of work & secrets ---------------------------------------------------------------

    public function testProofOfWorkRoundTrip(): void
    {
        $pow = new ProofOfWork(str_repeat('s', 32));
        $token = $pow->issue('198.51.100.1', 10, 60);
        $nonce = ProofOfWork::solve($token, 10);
        self::assertNotNull($nonce);
        self::assertNull($pow->verify($token, $nonce, '198.51.100.1'));
        self::assertSame('client mismatch', $pow->verify($token, $nonce, '198.51.100.2'));
        self::assertSame('invalid token', $pow->verify($token . 'x', $nonce, '198.51.100.1'));
        self::assertSame('invalid token', (new ProofOfWork(str_repeat('t', 32)))->verify($token, $nonce, '198.51.100.1'));
        self::assertSame('expired', $pow->verify($token, $nonce, '198.51.100.1', microtime(true) + 120));
        $bad = $nonce === '0' ? '1' : '0';
        self::assertNotNull($pow->verify($token, $bad . 'zz', '198.51.100.1'));
    }

    public function testChallengeIdOnlyForValidTokens(): void
    {
        $pow = new ProofOfWork(str_repeat('s', 32));
        $a = $pow->issue('198.51.100.1', 8, 300);
        $b = $pow->issue('198.51.100.1', 8, 300);
        self::assertNotNull($pow->challengeId($a));
        self::assertNotSame($pow->challengeId($a), $pow->challengeId($b));
        self::assertNull($pow->challengeId($a . 'x'));
        self::assertNull((new ProofOfWork(str_repeat('t', 32)))->challengeId($a));
        self::assertNull($pow->challengeId($pow->clearance('198.51.100.1', 'ua', 60)), 'a clearance is not a challenge');
    }

    public function testClearanceCookie(): void
    {
        $pow = new ProofOfWork(str_repeat('s', 32));
        $c = $pow->clearance('198.51.100.1', 'UA/1', 60);
        self::assertTrue($pow->validClearance($c, '198.51.100.1', 'UA/1'));
        self::assertFalse($pow->validClearance($c, '198.51.100.1', 'UA/2'), 'bound to the user agent');
        self::assertFalse($pow->validClearance($c, '198.51.100.9', 'UA/1'), 'bound to the client');
        self::assertFalse($pow->validClearance($c, '198.51.100.1', 'UA/1', microtime(true) + 120), 'expires');
        $token = $pow->issue('198.51.100.1', 8, 60);
        self::assertFalse($pow->validClearance($token, '198.51.100.1', 'UA/1'), 'a challenge token is not a clearance');
    }

    public function testDifficultyBits(): void
    {
        self::assertTrue(ProofOfWork::meetsDifficulty("\x00\x0f" . str_repeat("\xff", 30), 12));
        self::assertFalse(ProofOfWork::meetsDifficulty("\x00\x1f" . str_repeat("\xff", 30), 12));
        self::assertTrue(ProofOfWork::meetsDifficulty("\x00\x00" . str_repeat("\xff", 30), 16));
    }

    public function testSecretIsGeneratedOnceAndReused(): void
    {
        $dir = self::$tmp . '/secret';
        $config = new Config();
        $a = Secret::resolve($config, $dir);
        self::assertSame(64, strlen($a));
        self::assertSame($a, Secret::resolve(new Config(), $dir));
        self::assertSame('explicit-secret-value', Secret::resolve(new Config(['secret' => 'explicit-secret-value']), $dir));
    }

    // --- Config -------------------------------------------------------------------------------

    public function testConfigMergeAndValidation(): void
    {
        $c = new Config(['rate_limit' => ['max' => 10], 'allow' => ['ips' => ['1.2.3.4']]]);
        self::assertSame(10, $c->int('rate_limit.max'));
        self::assertSame(60, $c->int('rate_limit.window'), 'unspecified keys keep their defaults');
        self::assertSame(['1.2.3.4'], $c->list('allow.ips'));
        self::assertNull($c->get('does.not.exist'));

        $short = new Config(['rate_limit' => ['login' => ['paths' => ['#^/signin$#']]]]);
        self::assertSame(['#^/signin$#'], $short->list('rate_limit.login.paths'), 'lists are replaced, not merged');

        $this->expectException(\InvalidArgumentException::class);
        new Config(['mode' => 'aggressive']);
    }

    public function testConfigRejectsBadRegex(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Config(['allow' => ['paths' => ['#unterminated']]]);
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function badRegexConfigs(): iterable
    {
        yield 'rule match' => [['rules' => [['id' => 'x', 'match' => '/[\/\]/']]], 'rules[0].match'];
        yield 'rule path' => [['rules' => [['id' => 'x', 'path' => '#^/a(']]], 'rules[0].path'];
        yield 'rule header' => [['rules' => [['id' => 'x', 'header' => ['user-agent' => 'evil']]]], 'rules[0].header.user-agent'];
        yield 'exception path' => [['exceptions' => [['path' => '#(']]], 'exceptions[0].path'];
        yield 'login paths' => [['rate_limit' => ['login' => ['paths' => ['#[']]]], 'rate_limit.login.paths'];
        yield 'recon extra' => [['recon' => ['extra_paths' => ['#(' => 50]]], 'recon.extra_paths'];
    }

    /** @param array<string, mixed> $overrides */
    #[\PHPUnit\Framework\Attributes\DataProvider('badRegexConfigs')]
    public function testEveryConfiguredRegexIsValidated(array $overrides, string $where): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($where);
        new Config($overrides);
    }

    public function testValidRulesAndExceptionsAreAccepted(): void
    {
        $config = new Config([
            'rules' => [['id' => 'patch', 'path' => '#^/export$#', 'input' => 'query:file', 'match' => '/[\/\\\\]|\.\./', 'header' => ['user-agent' => '/./']]],
            'exceptions' => [['path' => '#^/admin/#', 'signals' => ['xss.*']]],
        ]);
        self::assertCount(1, $config->list('rules'));
    }
}
