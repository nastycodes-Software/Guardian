<?php

declare(strict_types=1);

namespace Guardian\Management;

use Guardian\Storage\StorageDirectory;

/**
 * File helpers for management data kept in Guardian's storage directory.
 *
 * Everything is written atomically (temporary file, then rename) with owner-only permissions,
 * and starts with the same "<?php exit; ?>" preamble as the event log, so a storage directory
 * that ends up web-reachable never serves its contents. Data is JSON, never generated PHP:
 * a request must not execute anything the management plane wrote.
 */
final class Files
{
    public const PREAMBLE = "<?php exit; ?>\n";

    /** @param array<mixed> $data */
    public static function writeJson(string $file, array $data): void
    {
        $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR);
        self::writeAtomic($file, self::PREAMBLE . $json . "\n");
    }

    /** @return array<mixed>|null null when the file is missing or not valid */
    public static function readJson(string $file): ?array
    {
        if (!is_file($file)) {
            return null;
        }
        $raw = @file_get_contents($file);
        if (!is_string($raw)) {
            return null;
        }
        if (str_starts_with($raw, self::PREAMBLE)) {
            $raw = substr($raw, strlen(self::PREAMBLE));
        }
        $data = json_decode($raw, true);

        return is_array($data) ? $data : null;
    }

    public static function writeAtomic(string $file, string $contents, int $mode = 0600): void
    {
        $dir = dirname($file);
        StorageDirectory::prepare($dir);
        $tmp = $dir . '/.' . basename($file) . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (@file_put_contents($tmp, $contents, LOCK_EX) !== strlen($contents)) {
            @unlink($tmp);
            throw new \RuntimeException("Cannot write {$file}");
        }
        @chmod($tmp, $mode);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            throw new \RuntimeException("Cannot replace {$file}");
        }
    }

    /** Remove a directory tree (tests and CLI housekeeping). */
    public static function removeTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($dir);
    }
}
