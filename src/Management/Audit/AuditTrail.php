<?php

declare(strict_types=1);

namespace Guardian\Management\Audit;

use Guardian\Config;
use Guardian\Management\Files;
use Guardian\Storage\StorageDirectory;
use Guardian\Storage\StoreFactory;

/**
 * Tamper-evident record of administrative changes to one installation: policy revisions, bans,
 * unbans. Written by the CLI, including the commands the desktop app runs over SSH.
 *
 * Each entry carries the SHA-256 of its predecessor, so removing or editing an entry breaks
 * the chain at that point and {@see AuditTrail::verify()} reports where. This does not stop
 * someone with write access to the storage directory from rewriting the whole file, but it
 * makes silent edits detectable.
 */
final class AuditTrail
{
    private const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    public function __construct(private readonly string $file)
    {
    }

    public static function forConfig(Config $config): self
    {
        return new self(StoreFactory::storagePath($config) . '/audit/audit.log.php');
    }

    public function file(): string
    {
        return $this->file;
    }

    /**
     * Append an entry.
     *
     * @param string $actor who did it: "cli:alice"
     * @param array<string, mixed> $details
     * @return array<string, mixed> the entry as written
     */
    public function record(string $actor, string $action, string $target = '', array $details = [], ?int $time = null): array
    {
        StorageDirectory::prepare(dirname($this->file));
        $fh = @fopen($this->file, 'c+b');
        if ($fh === false) {
            throw new \RuntimeException("Cannot open audit trail {$this->file}");
        }
        try {
            flock($fh, LOCK_EX);
            $prev = self::GENESIS;
            $seq = 0;
            $last = self::lastLine($fh);
            if ($last !== null) {
                $data = json_decode($last, true);
                if (is_array($data) && is_string($data['hash'] ?? null)) {
                    $prev = $data['hash'];
                    $seq = (int) ($data['seq'] ?? 0);
                }
            }
            $entry = [
                'seq' => $seq + 1,
                'time' => $time ?? time(),
                'actor' => self::clean($actor, 200),
                'action' => self::clean($action, 100),
                'target' => self::clean($target, 300),
                'details' => $details,
                'prev' => $prev,
            ];
            $entry['hash'] = self::digest($entry);
            fseek($fh, 0, SEEK_END);
            if (ftell($fh) === 0) {
                fwrite($fh, Files::PREAMBLE);
            }
            fwrite($fh, json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION) . "\n");
            fflush($fh);
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
        @chmod($this->file, 0600);

        return $entry;
    }

    /**
     * Entries in order, oldest first, optionally only those after a sequence number.
     *
     * @return \Generator<int, array<string, mixed>>
     */
    public function read(int $afterSeq = 0): \Generator
    {
        $fh = is_file($this->file) ? @fopen($this->file, 'rb') : false;
        if ($fh === false) {
            return;
        }
        try {
            while (($line = fgets($fh)) !== false) {
                if ($line === Files::PREAMBLE || trim($line) === '') {
                    continue;
                }
                $data = json_decode($line, true);
                if (is_array($data) && (int) ($data['seq'] ?? 0) > $afterSeq) {
                    yield $data;
                }
            }
        } finally {
            fclose($fh);
        }
    }

    /**
     * Check the hash chain.
     *
     * @return array{ok: bool, entries: int, broken_at: int|null, reason: string|null}
     */
    public function verify(): array
    {
        $prev = self::GENESIS;
        $n = 0;
        $expectedSeq = 1;
        foreach ($this->read() as $entry) {
            $n++;
            $hash = (string) ($entry['hash'] ?? '');
            unset($entry['hash']);
            if ((int) ($entry['seq'] ?? 0) !== $expectedSeq) {
                return ['ok' => false, 'entries' => $n, 'broken_at' => (int) ($entry['seq'] ?? 0), 'reason' => 'sequence gap (an entry was removed)'];
            }
            if (($entry['prev'] ?? null) !== $prev) {
                return ['ok' => false, 'entries' => $n, 'broken_at' => $expectedSeq, 'reason' => 'chain broken (an earlier entry was changed or removed)'];
            }
            if (!hash_equals(self::digest($entry), $hash)) {
                return ['ok' => false, 'entries' => $n, 'broken_at' => $expectedSeq, 'reason' => 'entry was modified'];
            }
            $prev = $hash;
            $expectedSeq++;
        }

        return ['ok' => true, 'entries' => $n, 'broken_at' => null, 'reason' => null];
    }

    /** @param array<string, mixed> $entry without "hash" */
    public static function digest(array $entry): string
    {
        unset($entry['hash']);

        return hash('sha256', (string) json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION));
    }

    /** @param resource $fh */
    private static function lastLine($fh): ?string
    {
        fseek($fh, 0, SEEK_END);
        $size = ftell($fh);
        if ($size === false || $size === 0) {
            return null;
        }
        $chunk = '';
        $pos = $size;
        while ($pos > 0) {
            $read = (int) min(8192, $pos);
            $pos -= $read;
            fseek($fh, $pos);
            $chunk = (string) fread($fh, $read) . $chunk;
            $trimmed = rtrim($chunk, "\n");
            $nl = strrpos($trimmed, "\n");
            if ($nl !== false) {
                return substr($trimmed, $nl + 1);
            }
        }
        $trimmed = rtrim($chunk, "\n");

        return $trimmed === '' || $trimmed . "\n" === Files::PREAMBLE ? null : $trimmed;
    }

    private static function clean(string $s, int $max): string
    {
        $s = preg_replace('/[\x00-\x1F\x7F]/', '?', $s) ?? '';

        return strlen($s) > $max ? substr($s, 0, $max) : $s;
    }
}
