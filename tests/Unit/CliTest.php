<?php

declare(strict_types=1);

namespace Guardian\Tests\Unit;

use Guardian\Cli\Application;
use Guardian\Config;
use Guardian\Guardian;
use Guardian\Http\Request;
use PHPUnit\Framework\TestCase;

final class CliTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/guardian-cli-' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700, true);
    }

    protected function tearDown(): void
    {
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
        }
        rmdir($this->dir);
    }

    public function testPrintableNeutralisesControlSequences(): void
    {
        self::assertSame('plain text, café', Application::printable('plain text, café'));
        self::assertSame('?]0;owned?? ?[2J', Application::printable("\x1B]0;owned\x07\x00 \x1B[2J"));
        self::assertSame('csi ?31m', Application::printable("csi \u{009B}31m"), 'C1 controls in UTF-8');
        self::assertSame('raw ??', Application::printable("raw \x9B\xFF"), 'invalid UTF-8 is reduced to ASCII');
    }

    public function testAttackerControlledStateIsPrintedSafely(): void
    {
        $config = $this->dir . '/config.php';
        file_put_contents($config, '<?php return ' . var_export(['storage' => ['driver' => 'file', 'path' => $this->dir . '/var']], true) . ';');
        $guardian = Guardian::create(Config::fromFile($config));
        $ua = "Mozilla/5.0 \x1B]0;pwned\x07\x1B[2J\x1B[1A";
        $guardian->engine()->process(Request::create('GET', '/?q=' . rawurlencode("1' OR '1'='1"), ['User-Agent' => $ua], [], [], '198.51.100.9'));

        $out = fopen('php://memory', 'w+b');
        self::assertIsResource($out);
        $code = (new Application($config, $out))->run(['guardian', 'client', '198.51.100.9']);
        rewind($out);
        $printed = (string) stream_get_contents($out);

        self::assertSame(0, $code);
        self::assertStringContainsString('User-Agent   : Mozilla/5.0 ?]0;pwned??[2J?[1A', $printed);
        self::assertDoesNotMatchRegularExpression('/[\x00-\x09\x0B\x0C\x0E-\x1F\x7F]/', $printed, 'only line breaks remain');
    }

    public function testWritesAnHtmlReport(): void
    {
        $config = $this->dir . '/config.php';
        file_put_contents($config, '<?php return ' . var_export(['storage' => ['driver' => 'file', 'path' => $this->dir . '/var']], true) . ';');
        $guardian = Guardian::create(Config::fromFile($config));
        $request = Request::create('GET', '/?q=' . rawurlencode("1' OR '1'='1"), ['User-Agent' => 'curl/8.4.0'], [], [], '198.51.100.9');
        $guardian->eventLog()->record($guardian->engine()->process($request), $request, 'protect');
        $guardian->engine()->ban('203.0.113.50', 600, 'manual ban');

        $out = fopen('php://memory', 'w+b');
        self::assertIsResource($out);
        $file = $this->dir . '/report.html';
        $code = (new Application($config, $out))->run(['guardian', 'report', '--html=' . $file, '--days=1']);
        rewind($out);

        self::assertSame(0, $code);
        self::assertStringContainsString('Wrote ' . $file . ' (1 events, 1 active bans, last 1 day(s)).', (string) stream_get_contents($out));
        $html = (string) file_get_contents($file);
        self::assertStringContainsString('198.51.100.9', $html);
        self::assertStringContainsString('203.0.113.50', $html);
        self::assertStringContainsString('sqli.', $html);
    }
}
