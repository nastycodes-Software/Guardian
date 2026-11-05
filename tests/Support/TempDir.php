<?php

declare(strict_types=1);

namespace Guardian\Tests\Support;

/**
 * A private scratch directory per test, removed afterwards.
 */
trait TempDir
{
    private string $tmp = '';

    protected function tempDir(): string
    {
        if ($this->tmp === '') {
            $this->tmp = str_replace('\\', '/', sys_get_temp_dir()) . '/guardian-test-' . bin2hex(random_bytes(5));
            mkdir($this->tmp, 0700, true);
        }

        return $this->tmp;
    }

    /**
     * Write a Guardian configuration file storing its state under the scratch directory.
     *
     * @param array<string, mixed> $extra
     */
    protected function siteConfig(string $name = 'site', array $extra = []): string
    {
        $dir = $this->tempDir();
        $file = "{$dir}/{$name}.php";
        $config = array_replace_recursive(['storage' => ['driver' => 'sqlite', 'path' => "{$dir}/{$name}"]], $extra);
        file_put_contents($file, '<?php return ' . var_export($config, true) . ';');

        return $file;
    }

    protected function tearDown(): void
    {
        if ($this->tmp !== '' && is_dir($this->tmp)) {
            gc_collect_cycles(); // release SQLite handles before deleting their files (Windows)
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) {
                $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
            }
            @rmdir($this->tmp);
        }
        $this->tmp = '';
    }
}
