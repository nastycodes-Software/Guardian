<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit\Management;

use Guardian\Config;
use Guardian\Decision\Action;
use Guardian\Guardian;
use Guardian\Http\Request;
use Guardian\Management\Installation;
use Guardian\Management\Policy\PolicyCompiler;
use Guardian\Management\Policy\PolicyConflictException;
use Guardian\Management\Policy\PolicyDocument;
use Guardian\Management\Policy\PolicyException;
use Guardian\Management\Policy\PolicyStore;
use Guardian\Tests\Support\TempDir;
use PHPUnit\Framework\TestCase;

final class PolicyTest extends TestCase
{
    use TempDir;

    private const NOW = 1_800_000_000;

    /**
     * @param array<string, mixed> $input
     * @return array<string, string>
     */
    private function errorsOf(array $input): array
    {
        try {
            PolicyDocument::normalize($input, 'test', self::NOW);
        } catch (PolicyException $e) {
            return $e->errors;
        }

        return [];
    }

    public function testValidDocumentIsNormalized(): void
    {
        $doc = PolicyDocument::normalize([
            'settings' => ['thresholds.block' => '90', 'mode' => 'monitor'],
            'lists' => ['deny.ips' => ['198.51.100.0/24', ['value' => '198.51.100.0/24'], ['value' => '2001:db8::/32', 'comment' => 'lab', 'expires' => '7d']]],
            'weights' => ['bot.*' => 0.5],
        ], 'alice', self::NOW);

        self::assertSame(1, $doc['revision']);
        self::assertSame('alice', $doc['updated_by']);
        self::assertSame(90.0, $doc['settings']['thresholds.block'], 'numeric strings become numbers');
        self::assertCount(2, $doc['lists']['deny.ips'], 'duplicates are dropped');
        self::assertSame(self::NOW + 7 * 86400, $doc['lists']['deny.ips'][1]['expires']);
        self::assertSame(0.5, $doc['weights']['bot.*']);
    }

    public function testFileOnlySettingsAndModeOffAreRefused(): void
    {
        $errors = $this->errorsOf(['settings' => ['storage.path' => '/tmp/x', 'secret' => 'abc', 'trusted_proxies' => ['0.0.0.0/0'], 'mode' => 'off']]);

        self::assertArrayHasKey('settings.storage.path', $errors);
        self::assertArrayHasKey('settings.secret', $errors);
        self::assertArrayHasKey('settings.trusted_proxies', $errors);
        self::assertArrayHasKey('settings.mode', $errors, 'switching Guardian off is configuration-file only');
    }

    public function testInvalidValuesAreReportedPerField(): void
    {
        $errors = $this->errorsOf([
            'settings' => ['thresholds.block' => 0, 'challenge.difficulty' => 20, 'challenge.max_difficulty' => 10],
            'lists' => ['deny.ips' => ['not-an-ip'], 'deny.paths' => ['#(unclosed#'], 'nonsense' => []],
            'weights' => ['bot.*' => 99],
        ]);

        self::assertArrayHasKey('settings.thresholds.block', $errors);
        self::assertArrayHasKey('settings.challenge.max_difficulty', $errors);
        self::assertArrayHasKey('lists.deny.ips[0]', $errors);
        self::assertArrayHasKey('lists.deny.paths[0]', $errors);
        self::assertArrayHasKey('lists.nonsense', $errors);
        self::assertArrayHasKey('weights.bot.*', $errors);
    }

    public function testExceptionsMustBeNarrow(): void
    {
        self::assertArrayHasKey('exceptions[0].signals', $this->errorsOf(['exceptions' => [['path' => '#^/cms#']]]), 'no signals');
        self::assertArrayHasKey('exceptions[0].signals', $this->errorsOf(['exceptions' => [['path' => '#^/cms#', 'signals' => ['*']]]]), 'wildcard signal');
        self::assertArrayHasKey('exceptions[0].path', $this->errorsOf(['exceptions' => [['signals' => ['xss.*']]]]), 'unscoped');
        self::assertSame([], $this->errorsOf(['exceptions' => [['path' => '#^/cms/save$#', 'inputs' => ['body:content'], 'signals' => ['xss.*']]]]));
    }

    public function testRulesNeedAConditionAndInvalidExpiryIsRefused(): void
    {
        self::assertNotSame([], $this->errorsOf(['rules' => [['action' => 'block', 'description' => 'matches everything']]]));
        self::assertArrayHasKey('lists.deny.ips[0].expires', $this->errorsOf(['lists' => ['deny.ips' => [['value' => '192.0.2.1', 'expires' => 'soonish']]]]));
    }

    public function testSavedPolicyIsAppliedOnTopOfTheConfigurationFile(): void
    {
        $file = $this->siteConfig('site', ['thresholds' => ['block' => 70], 'deny' => ['ips' => ['192.0.2.1']]]);
        $inst = new Installation($file);
        $inst->savePolicy(['settings' => ['thresholds.block' => 95], 'lists' => ['deny.ips' => ['198.51.100.7']]], 'alice');

        $config = Config::fromFile($file);
        self::assertSame(95, $config->int('thresholds.block'), 'settings replace file values');
        self::assertSame(['192.0.2.1', '198.51.100.7'], $config->list('deny.ips'), 'lists are appended, file entries stay');
        self::assertSame(1, $config->policy()['revision'] ?? null);

        self::assertSame(70, Config::fromFile($file, false)->int('thresholds.block'), 'the file alone is unchanged');

        $response = Guardian::create($config)->handle(Request::create('GET', '/', [], [], [], '198.51.100.7', $config));
        self::assertSame(403, $response?->status, 'a denied address is blocked');
    }

    public function testExpiredEntriesLapseOnLoad(): void
    {
        $file = $this->siteConfig();
        $inst = new Installation($file);
        $inst->savePolicy(['lists' => ['deny.ips' => [['value' => '198.51.100.7', 'expires' => time() + 3600], ['value' => '198.51.100.8', 'expires' => time() + 1]]]], 'alice');

        self::assertContains('198.51.100.8', Config::fromFile($file)->list('deny.ips'));
        $later = Config::fromFile($file, false)->withManagedPolicy(time() + 60);
        self::assertSame(['198.51.100.7'], $later->list('deny.ips'));
    }

    public function testInvalidOverlayIsIgnoredNotFatal(): void
    {
        $file = $this->siteConfig('site', ['thresholds' => ['block' => 70]]);
        $store = PolicyStore::forConfig(Config::fromFile($file, false));
        @mkdir($store->dir(), 0700, true);
        file_put_contents($store->activeFile(), "<?php exit; ?>\n{\"schema\": 1, \"settings\": {\"thresholds.block\": \"garbage\"}");

        $previous = ini_set('error_log', $this->tempDir() . '/php-error.log');
        try {
            $config = Config::fromFile($file);
        } finally {
            ini_set('error_log', (string) $previous);
        }
        self::assertSame(70, $config->int('thresholds.block'));
        self::assertNull($config->policy());
    }

    public function testManagementPolicyFalseDisablesTheOverlay(): void
    {
        $file = $this->siteConfig('site', ['management' => ['policy' => false], 'thresholds' => ['block' => 70]]);
        $base = Config::fromFile($file, false);
        $store = PolicyStore::forConfig($base);
        $store->save(['settings' => ['thresholds.block' => 99]], $base, 'alice');

        self::assertSame(70, Config::fromFile($file)->int('thresholds.block'));
    }

    public function testRevisionsConflictHistoryAndRollback(): void
    {
        $file = $this->siteConfig();
        $base = Config::fromFile($file, false);
        $store = PolicyStore::forConfig($base);
        $store->save(['settings' => ['thresholds.block' => 80]], $base, 'alice', 0);
        $store->save(['settings' => ['thresholds.block' => 85]], $base, 'bob', 1);

        try {
            $store->save(['settings' => ['thresholds.block' => 99]], $base, 'carol', 1);
            self::fail('a stale revision must conflict');
        } catch (PolicyConflictException $e) {
            self::assertSame(2, $e->currentRevision);
        }

        self::assertSame([2, 1], array_column($store->history(), 'revision'));
        $store->rollback(1, $base, 'dave');
        $doc = $store->document();
        self::assertSame(3, $doc['revision'], 'a rollback is a new revision, history is kept');
        self::assertEquals(80, $doc['settings']['thresholds.block']);
        self::assertSame(80, Config::fromFile($file)->int('thresholds.block'));
    }

    public function testCompiledHashIsStableAndDetectsChanges(): void
    {
        $doc = PolicyDocument::normalize(['settings' => ['thresholds.block' => 90]], 'a', self::NOW);
        $same = PolicyDocument::normalize(['settings' => ['thresholds.block' => 90]], 'b', self::NOW + 50);
        $other = PolicyDocument::normalize(['settings' => ['thresholds.block' => 91]], 'a', self::NOW);

        self::assertSame(PolicyCompiler::hash($doc), PolicyCompiler::hash($same), 'metadata does not change the hash');
        self::assertNotSame(PolicyCompiler::hash($doc), PolicyCompiler::hash($other));
    }

    public function testSimulationComparesPolicyAndFile(): void
    {
        $file = $this->siteConfig();
        $inst = new Installation($file);
        $compiled = PolicyCompiler::compile(PolicyDocument::normalize(['lists' => ['allow.ips' => ['203.0.113.5']]], 'a', time()));

        $spec = ['method' => 'GET', 'uri' => "/?id=1' UNION SELECT password FROM users--", 'ip' => '203.0.113.5'];
        self::assertSame(Action::ALLOW, $inst->simulate($compiled, $spec)['decision']->action, 'the allow-listed address passes with the policy');
        self::assertSame(Action::BLOCK, $inst->simulate(null, $spec)['decision']->action, 'and is blocked by the file alone');
    }
}
