<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit\Management;

use Guardian\Cli\Application;
use Guardian\Config;
use Guardian\Http\Request;
use Guardian\Management\Installation;
use Guardian\Management\Audit\AuditTrail;
use Guardian\Tests\Support\TempDir;
use PHPUnit\Framework\TestCase;

final class ManagementCliTest extends TestCase
{
    use TempDir;

    /**
     * @param list<string> $args
     * @return array{0: int, 1: string}
     */
    private function cli(string $config, array $args): array
    {
        $out = fopen('php://memory', 'w+b');
        self::assertIsResource($out);
        $code = (new Application($config, $out))->run(['guardian', ...$args]);
        rewind($out);

        return [$code, (string) stream_get_contents($out)];
    }

    public function testPolicyCommandsEditTheOverlayAndAreAudited(): void
    {
        $file = $this->siteConfig('site', ['thresholds' => ['block' => 70]]);

        self::assertSame(0, $this->cli($file, ['policy', 'set', 'thresholds.block', '85'])[0]);
        self::assertSame(0, $this->cli($file, ['policy', 'deny', 'ip', '198.51.100.0/24', '--expires=7d', '--note=scanner range'])[0]);
        [$code, $show] = $this->cli($file, ['policy', 'show']);
        self::assertSame(0, $code);
        self::assertStringContainsString('thresholds.block', $show);
        self::assertStringContainsString('198.51.100.0/24', $show);

        $config = Config::fromFile($file);
        self::assertEquals(85, $config->get('thresholds.block'));
        self::assertContains('198.51.100.0/24', $config->list('deny.ips'));

        self::assertNotSame(0, $this->cli($file, ['policy', 'set', 'storage.path', '/tmp'])[0], 'file-only keys are refused');

        self::assertSame(0, $this->cli($file, ['policy', 'rollback', '1'])[0]);
        self::assertNotContains('198.51.100.0/24', Config::fromFile($file)->list('deny.ips'));
        [, $history] = $this->cli($file, ['policy', 'history']);
        self::assertStringContainsString('3', $history);

        [, $export] = $this->cli($file, ['policy', 'export']);
        $exported = $this->tempDir() . '/policy.json';
        file_put_contents($exported, $export);
        self::assertSame(0, $this->cli($file, ['policy', 'validate', $exported])[0]);

        self::assertSame(0, $this->cli($file, ['policy', 'clear'])[0]);
        self::assertEquals(70, Config::fromFile($file)->get('thresholds.block'), 'cleared: back to the file');

        $actions = array_column(iterator_to_array(AuditTrail::forConfig(Config::fromFile($file, false))->read(), false), 'action');
        self::assertContains('policy.save', $actions);
        self::assertContains('policy.rollback', $actions);
    }

    public function testBansAreAuditedAndTamperingIsReported(): void
    {
        $file = $this->siteConfig();
        self::assertSame(0, $this->cli($file, ['ban', '192.0.2.10', '--duration=600'])[0]);
        self::assertSame(0, $this->cli($file, ['unban', '192.0.2.10'])[0]);
        [$code, $out] = $this->cli($file, ['audit', 'verify']);
        self::assertSame(0, $code, $out);

        $trail = AuditTrail::forConfig(Config::fromFile($file, false));
        $contents = (string) file_get_contents($trail->file());
        file_put_contents($trail->file(), str_replace('192.0.2.10', '192.0.2.11', $contents));
        self::assertSame(2, $this->cli($file, ['audit', 'verify'])[0]);
    }

    /**
     * @param list<string> $args
     * @return mixed the decoded JSON of a command that prints JSON
     */
    private function json(string $config, array $args): mixed
    {
        [$code, $out] = $this->cli($config, [...$args, '--json']);
        self::assertContains($code, [0, 2], $out);
        self::assertSame(1, substr_count(rtrim($out, "\n"), "\n") + 1, 'JSON is printed on one line');

        return json_decode($out, true, 512, JSON_THROW_ON_ERROR);
    }

    /** Requests with attacks, so the event log, clients and reports have something to show. */
    private function traffic(string $file): void
    {
        $inst = new Installation($file);
        foreach (['/.env', '/?q=%3Cscript%3Ealert(1)%3C/script%3E', "/?n=\u{00e9}\x1b[31m"] as $uri) {
            $inst->guardian()->handle(Request::create('GET', $uri, [], [], [], '203.0.113.9', $inst->config()));
        }
    }

    public function testHealthAsJson(): void
    {
        $health = $this->json($this->siteConfig(), ['health']);
        self::assertSame('standalone', $health['edition']);
        self::assertArrayHasKey('checks', $health);
    }

    public function testEventsAreFollowedWithACursor(): void
    {
        $file = $this->siteConfig();
        $end = $this->json($file, ['events', '--cursor=end']);
        self::assertSame([], $end['events']);
        $this->traffic($file);

        $all = $this->json($file, ['events']);
        self::assertCount(3, $all['events']);
        $new = $this->json($file, ['events', '--cursor=' . $end['cursor']]);
        self::assertCount(3, $new['events'], 'everything after the cursor taken before the traffic');
        self::assertSame([], $this->json($file, ['events', '--cursor=' . $new['cursor']])['events']);

        self::assertSame(1, $this->cli($file, ['events', '--cursor=../../etc/passwd:0', '--json'])[0], 'a cursor names a log file only');
    }

    public function testReadCommandsPrintJson(): void
    {
        $file = $this->siteConfig();
        $this->traffic($file);
        $this->cli($file, ['ban', '192.0.2.10', '600', '--reason=test']);

        $report = $this->json($file, ['report', '--days=1']);
        self::assertSame(3, $report['total']);
        self::assertNotEmpty($report['timeline']);
        self::assertSame('203.0.113.9', $report['clients'][0]['key']);

        $log = $this->json($file, ['log', '--limit=2']);
        self::assertCount(2, $log);

        self::assertSame('192.0.2.10', $this->json($file, ['bans'])[0]['ip']);
        $clients = $this->json($file, ['clients']);
        self::assertEqualsCanonicalizing(['192.0.2.10', '203.0.113.9'], array_column($clients, 'ip'));
        self::assertTrue($this->json($file, ['client', '192.0.2.10'])['banned']);
        self::assertFalse($this->json($file, ['client', '198.51.100.1'])['known']);

        $check = $this->json($file, ['check', 'GET /?id=1%27%20OR%20%271%27%3D%271']);
        self::assertFalse($check['allowed']);
        self::assertNotEmpty($check['signals']);

        $audit = $this->json($file, ['audit']);
        self::assertSame('client.ban', $audit[0]['action']);
        self::assertTrue($this->json($file, ['audit', 'verify'])['ok']);

        $layers = $this->json($file, ['config']);
        self::assertSame($file, $layers['config_file']);
        self::assertSame($layers['file']['mode'], $layers['effective']['mode']);

        $secret = $this->siteConfig('secret', ['secret' => str_repeat('a1', 32)]);
        [, $out] = $this->cli($secret, ['config', '--json']);
        self::assertStringNotContainsString(str_repeat('a1', 32), $out, 'the secret is never printed');
        self::assertSame('[redacted]', json_decode($out, true)['effective']['secret']);

        $schema = $this->json($file, ['policy', 'schema']);
        self::assertArrayHasKey('thresholds.block', $schema['settings']);
    }

    public function testHtmlReportOnStandardOutput(): void
    {
        $file = $this->siteConfig();
        $this->traffic($file);
        [$code, $html] = $this->cli($file, ['report', '--html=-']);
        self::assertSame(0, $code);
        self::assertMatchesRegularExpression('/^<!doctype html>/i', $html);
        self::assertStringNotContainsString("\x1b", $html);
    }

    public function testConfigValidate(): void
    {
        $file = $this->siteConfig();
        self::assertSame(0, $this->cli($file, ['config', 'validate', $file])[0]);
        $bad = $this->tempDir() . '/bad.php';
        file_put_contents($bad, "<?php return ['mode' => 'sideways'];");
        self::assertSame(1, $this->cli($file, ['config', 'validate', $bad])[0]);
    }
}
