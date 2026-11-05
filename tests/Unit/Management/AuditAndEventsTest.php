<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit\Management;

use Guardian\Http\Request;
use Guardian\Management\Audit\AuditTrail;
use Guardian\Management\Events\EventReader;
use Guardian\Management\Installation;
use Guardian\Tests\Support\TempDir;
use PHPUnit\Framework\TestCase;

final class AuditAndEventsTest extends TestCase
{
    use TempDir;

    private function trail(): AuditTrail
    {
        $trail = new AuditTrail($this->tempDir() . '/audit/audit.log.php');
        $trail->record('cli:alice', 'ban', '192.0.2.1', ['seconds' => 600]);
        $trail->record('cli:bob', 'policy.save', 'revision 2', ['changes' => ['thresholds.block']]);
        $trail->record('cli:alice', 'unban', '192.0.2.1');

        return $trail;
    }

    /** @return list<string> */
    private function lines(AuditTrail $trail): array
    {
        return explode("\n", rtrim((string) file_get_contents($trail->file()), "\n"));
    }

    /** @param list<string> $lines */
    private function write(AuditTrail $trail, array $lines): void
    {
        file_put_contents($trail->file(), implode("\n", $lines) . "\n");
    }

    public function testChainIsIntactAndReadable(): void
    {
        $trail = $this->trail();
        self::assertSame(['ok' => true, 'entries' => 3, 'broken_at' => null, 'reason' => null], $trail->verify());
        $entries = iterator_to_array($trail->read(), false);
        self::assertSame([1, 2, 3], array_column($entries, 'seq'));
        self::assertSame(['ban', 'policy.save', 'unban'], array_column($entries, 'action'));
        self::assertSame(['unban'], array_column(iterator_to_array($trail->read(2), false), 'action'), 'read after a sequence number');
        self::assertStringStartsWith('<?php', (string) file_get_contents($trail->file()), 'never served as text by a web server');
    }

    public function testModifiedEntryIsDetected(): void
    {
        $trail = $this->trail();
        $lines = $this->lines($trail);
        $last = count($lines) - 2; // the second entry
        $lines[$last] = str_replace('cli:bob', 'cli:eve', $lines[$last]);
        $this->write($trail, $lines);

        $result = $trail->verify();
        self::assertFalse($result['ok']);
        self::assertSame(2, $result['broken_at']);
    }

    public function testRemovedEntryIsDetected(): void
    {
        $trail = $this->trail();
        $lines = $this->lines($trail);
        array_splice($lines, count($lines) - 2, 1);
        $this->write($trail, $lines);

        self::assertFalse($trail->verify()['ok']);
    }

    public function testRecomputedHashStillBreaksTheChain(): void
    {
        $trail = $this->trail();
        $lines = $this->lines($trail);
        $i = count($lines) - 2;
        $entry = json_decode($lines[$i], true);
        $entry['actor'] = 'cli:eve';
        unset($entry['hash']);
        $entry['hash'] = AuditTrail::digest($entry);
        $lines[$i] = (string) json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $this->write($trail, $lines);

        $result = $trail->verify();
        self::assertFalse($result['ok'], 'the next entry still points at the original hash');
        self::assertSame(3, $result['broken_at']);
    }

    public function testAppendContinuesTheChainAfterReopen(): void
    {
        $this->trail();
        $again = new AuditTrail($this->tempDir() . '/audit/audit.log.php');
        $entry = $again->record('cli:carol', 'policy.rollback');
        self::assertSame(4, $entry['seq']);
        self::assertTrue($again->verify()['ok']);
    }

    public function testEventReaderFollowsTheLogWithACursor(): void
    {
        $inst = new Installation($this->siteConfig());
        $guardian = $inst->guardian();
        foreach (['/.env', '/wp-login.php', '/.git/config'] as $uri) {
            $guardian->handle(Request::create('GET', $uri, [], [], [], '203.0.113.9', $inst->config()));
        }
        $reader = new EventReader($inst->eventDir());

        $first = $reader->read(null, 2);
        self::assertCount(2, $first['events']);
        self::assertTrue($first['more']);
        $rest = $reader->read($first['cursor']);
        self::assertCount(1, $rest['events']);
        self::assertFalse($rest['more']);
        self::assertSame('/.git/config', $rest['events'][0]['uri'] ?? $rest['events'][0]['path'] ?? null);

        self::assertSame([], $reader->read($rest['cursor'])['events'], 'nothing new');

        // A line still being written is not consumed until it is complete.
        $file = $inst->eventDir() . '/' . $rest['cursor']['file'];
        file_put_contents($file, '{"time":1,"action":"bl', FILE_APPEND);
        $partial = $reader->read($rest['cursor']);
        self::assertSame([], $partial['events']);
        self::assertSame($rest['cursor'], $partial['cursor']);
    }
}
