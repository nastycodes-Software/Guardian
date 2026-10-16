<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit;

use Guardian\Analysis\Analyzer;
use Guardian\Config;
use Guardian\Detection\BotDetector;
use Guardian\Detection\ProtocolDetector;
use Guardian\Detection\ReconDetector;
use Guardian\Detection\RuleDetector;
use Guardian\Detection\Signal;
use Guardian\Detection\UploadDetector;
use Guardian\Http\Request;
use Guardian\Inspection\Input;
use Guardian\Inspection\InputCollector;
use PHPUnit\Framework\TestCase;

final class RequestDetectorTest extends TestCase
{
    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    /** @param list<Signal> $signals */
    private static function ids(array $signals): array
    {
        return array_map(static fn (Signal $s) => $s->id, $signals);
    }

    public function testProtocolAnomalies(): void
    {
        $d = new ProtocolDetector(new Config());
        self::assertContains('protocol.debug_method', self::ids($d->inspectRequest(Request::create('TRACE', '/'))));
        self::assertContains('protocol.method_not_allowed', self::ids($d->inspectRequest(Request::create('PROPFIND', '/'))));
        self::assertContains('protocol.url_override', self::ids($d->inspectRequest(Request::create('GET', '/', ['X-Original-URL' => '/admin']))));
        self::assertContains('code.jndi', self::ids($d->inspectRequest(Request::create('GET', '/', ['X-Api-Version' => '${jndi:ldap://x/a}']))));
        self::assertContains('protocol.uri_too_long', self::ids($d->inspectRequest(Request::create('GET', '/?' . str_repeat('a', 5000)))));
        self::assertSame([], $d->inspectRequest(Request::create('GET', '/products?id=1')));
    }

    public function testExpectedHosts(): void
    {
        $d = new ProtocolDetector(new Config(['protocol' => ['expected_hosts' => ['example.com', '*.example.com']]]));
        self::assertSame([], $d->inspectRequest(Request::create('GET', '/', ['Host' => 'www.example.com'])));
        self::assertContains('protocol.unexpected_host', self::ids($d->inspectRequest(Request::create('GET', '/', ['Host' => '203.0.113.5']))));
    }

    public function testReconProbesAndScanners(): void
    {
        $d = new ReconDetector(new Config());
        foreach (['/.env', '/.git/config', '/wp-config.php.bak', '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', '/backup.sql', '/phpinfo.php'] as $path) {
            self::assertContains('recon.sensitive_path', self::ids($d->inspectRequest(Request::create('GET', $path, ['User-Agent' => self::CHROME]))), $path);
        }
        self::assertContains('scanner.user_agent', self::ids($d->inspectRequest(Request::create('GET', '/', ['User-Agent' => 'sqlmap/1.7.2#stable (https://sqlmap.org)']))));
        self::assertContains('bot.http_library', self::ids($d->inspectRequest(Request::create('GET', '/', ['User-Agent' => 'curl/8.4.0']))));
        self::assertSame([], $d->inspectRequest(Request::create('GET', '/blog/hello-world', ['User-Agent' => self::CHROME])));
        self::assertSame([], $d->inspectRequest(Request::create('GET', '/.well-known/security.txt', ['User-Agent' => self::CHROME])));
    }

    public function testReconIgnorePaths(): void
    {
        $d = new ReconDetector(new Config(['recon' => ['ignore_paths' => ['#^/phpinfo\.php$#']]]));
        self::assertSame([], $d->inspectRequest(Request::create('GET', '/phpinfo.php', ['User-Agent' => self::CHROME])));
    }

    public function testBotHeaderConsistency(): void
    {
        $d = new BotDetector();
        $real = ['User-Agent' => self::CHROME, 'Accept' => 'text/html', 'Accept-Language' => 'en', 'Accept-Encoding' => 'gzip', 'Sec-Fetch-Mode' => 'navigate'];
        self::assertSame([], $d->inspectRequest(Request::create('GET', '/', $real, [], [], '198.51.100.1', null, true)));
        $fake = $d->inspectRequest(Request::create('GET', '/', ['User-Agent' => self::CHROME], [], [], '198.51.100.1', null, true));
        self::assertSame('bot.header_mismatch', $fake[0]->id);
        self::assertLessThanOrEqual(25, $fake[0]->score, 'header heuristics must never block on their own');
    }

    public function testUploads(): void
    {
        $tmp = tempnam(sys_get_temp_dir(), 'gup');
        // Deliberately harmless PHP: real web-shell fixtures get quarantined by antivirus.
        file_put_contents($tmp, "GIF89a<?php echo 'polyglot'; ?>");
        $r = new Request('POST', '/upload', '/upload', '', ['host' => 'x'], [], [], [], [
            ['field' => 'avatar', 'name' => 'avatar.gif', 'type' => 'image/gif', 'size' => 30, 'tmp' => $tmp],
            ['field' => 'doc', 'name' => 'shell.php', 'type' => 'text/plain', 'size' => 1, 'tmp' => ''],
            ['field' => 'cfg', 'name' => '.htaccess', 'type' => 'text/plain', 'size' => 1, 'tmp' => ''],
            ['field' => 'img', 'name' => 'image.php.jpg', 'type' => 'image/jpeg', 'size' => 1, 'tmp' => ''],
            ['field' => 'ok', 'name' => 'holiday photo.jpg', 'type' => 'image/jpeg', 'size' => 1, 'tmp' => ''],
        ], '', '1.2.3.4', '1.2.3.4', false);
        $ids = self::ids((new UploadDetector())->inspectRequest($r));
        unlink($tmp);
        self::assertContains('upload.php_content', $ids);
        self::assertContains('upload.executable', $ids);
        self::assertContains('upload.config_override', $ids);
        self::assertContains('upload.double_extension', $ids);
        self::assertCount(4, $ids, 'the harmless JPEG must not be flagged');
    }

    public function testDeclarativeAndCallableRules(): void
    {
        $config = new Config();
        $rules = new RuleDetector([
            ['id' => 'office-only', 'path' => '#^/admin#', 'not_ip' => ['10.0.0.0/8'], 'score' => 100, 'message' => 'Admin outside office'],
            ['id' => 'debug-param', 'input' => 'query:debug', 'match' => '/^1$/', 'score' => 40],
            static fn (Request $r): ?Signal => $r->header('x-evil') !== '' ? new Signal('rule.evil', 'custom', 90, 'Evil header') : null,
        ]);
        $req = Request::create('GET', '/admin/users?debug=1', ['X-Evil' => 'yes'], [], [], '203.0.113.9', $config);
        $ids = self::ids($rules->evaluate($req, (new InputCollector($config))->collect($req)));
        self::assertSame(['rule.office-only', 'rule.debug-param', 'rule.evil'], $ids);

        $office = Request::create('GET', '/admin/users', [], [], [], '10.1.2.3', $config);
        self::assertSame([], $rules->evaluate($office, (new InputCollector($config))->collect($office)));
    }

    public function testInputCollectorFlattensAndLimits(): void
    {
        $config = new Config(['inspect' => ['max_inputs' => 5, 'max_value_length' => 300]]);
        $collector = new InputCollector($config);
        $req = Request::create('POST', '/a/b?x=1&arr[k]=v&' . http_build_query(['$ne' => 1]), ['Content-Type' => 'application/json', 'User-Agent' => 'UA'], '{"user":{"name":"bob","tags":["a","b"]},"n":5}', ['sid' => 'abc']);
        $locations = array_map(static fn (Input $i) => $i->location(), $collector->collect($req));
        self::assertSame(['path', 'query:x', 'query:arr[k]', 'query:$ne#key', 'query:$ne'], $locations);
        self::assertTrue($collector->wasTruncated());

        $long = Request::create('GET', '/?q=' . str_repeat('a', 1000) . 'UNION', [], [], [], '1.2.3.4', $config);
        $inputs = (new InputCollector($config))->collect($long);
        self::assertStringEndsWith('UNION', end($inputs)->value, 'tail of an oversized value must still be inspected');
    }

    public function testOversizedValuesAreInspectedCompletely(): void
    {
        $config = new Config(['inspect' => ['max_value_length' => 1000]]);
        $value = str_repeat('a', 2500) . 'NEEDLE' . str_repeat('b', 2500);
        $collector = new InputCollector($config);
        $inputs = $collector->collect(Request::create('POST', '/', [], ['t' => $value]));
        self::assertGreaterThan(1, count($inputs));
        foreach ($inputs as $input) {
            self::assertSame('body:t', $input->location());
            self::assertLessThanOrEqual(1000, strlen($input->value));
        }
        self::assertCount(1, array_filter($inputs, static fn (Input $i) => str_contains($i->value, 'NEEDLE')), 'the middle is inspected');
        self::assertStringEndsWith('b', end($inputs)->value);
        self::assertFalse($collector->wasIncomplete());

        // Every offset is covered by a window that also holds the following 200 bytes.
        for ($pos = 0; $pos < strlen($value) - 200; $pos += 97) {
            $needle = substr($value, 0, $pos) . 'X' . str_repeat('y', 199);
            $padded = $needle . substr($value, strlen($needle));
            $found = array_filter((new InputCollector($config))->collect(Request::create('POST', '/', [], ['t' => $padded])), static fn (Input $i) => str_contains($i->value, 'X' . str_repeat('y', 199)));
            self::assertNotSame([], $found, "payload at offset {$pos}");
        }
    }

    public function testScanBudgetIsBoundedAndFlagged(): void
    {
        $config = new Config(['inspect' => ['max_value_length' => 1000, 'max_scan_bytes' => 3000]]);
        $collector = new InputCollector($config);
        $inputs = $collector->collect(Request::create('POST', '/', [], ['t' => str_repeat('a', 10_000) . 'TAIL']));
        self::assertTrue($collector->wasIncomplete());
        self::assertLessThanOrEqual(5, count($inputs));
        self::assertStringEndsWith('TAIL', end($inputs)->value, 'the tail is inspected even past the budget');

        $signals = (new Analyzer($config))->analyze(Request::create('POST', '/', [], ['t' => str_repeat('a', 10_000)]))->signals;
        self::assertContains('protocol.inspection_limit', self::ids($signals));
    }

    public function testOversizedBodies(): void
    {
        $config = new Config(['inspect' => ['max_body_bytes' => 2000, 'max_value_length' => 1000]]);
        $json = Request::create('POST', '/api', ['Content-Type' => 'text/plain'], str_repeat('a', 2001));
        $collector = new InputCollector($config);
        $collector->collect($json);
        self::assertTrue($collector->wasIncomplete(), 'a body cut at max_body_bytes is flagged');

        $upload = Request::create('PUT', '/upload', ['Content-Type' => 'application/octet-stream'], str_repeat("", 50_000));
        $collector = new InputCollector($config);
        $inputs = $collector->collect($upload);
        self::assertFalse($collector->wasIncomplete(), 'binary uploads are not flagged');
        self::assertCount(1, array_filter($inputs, static fn (Input $i) => $i->source === Input::RAW), 'binary bodies keep head and tail windows only');

        $svg = Request::create('PUT', '/upload', ['Content-Type' => 'image/svg+xml'], str_repeat(' ', 5000) . '<svg onload=alert(1)>' . str_repeat(' ', 5000));
        $inputs = (new InputCollector($config))->collect($svg);
        self::assertNotSame([], array_filter($inputs, static fn (Input $i) => str_contains($i->value, 'onload')), 'SVG is markup, not binary');
    }
}
