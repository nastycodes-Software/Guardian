<?php

declare(strict_types=1);

namespace Guardian\Logging;

use Guardian\Config;
use Guardian\Decision\Decision;
use Guardian\Http\Request;
use Guardian\Storage\StorageDirectory;

/**
 * Append-only JSON-lines security event log, one file per day.
 *
 * Files are named *.log.php and start with "<?php exit; ?>" so they cannot be downloaded even
 * if the directory ends up web-reachable on a server that ignores .htaccess.
 */
final class EventLog
{
    private const PREAMBLE = "<?php exit; ?>\n";

    public function __construct(private readonly string $dir, private readonly int $retentionDays = 14)
    {
    }

    public static function fromConfig(Config $config, string $storagePath): self
    {
        $path = $config->get('log.path');

        return new self(is_string($path) && $path !== '' ? rtrim($path, '/\\') : $storagePath . '/log', max(1, $config->int('log.retention_days')));
    }

    public function dir(): string
    {
        return $this->dir;
    }

    /** @param array<string, mixed> $extra */
    public function record(Decision $decision, Request $request, string $mode, array $extra = []): void
    {
        $entry = [
            'time' => date('c'),
            'incident' => $decision->incident,
            'action' => $decision->action->value,
            'enforced' => $decision->enforced,
            'mode' => $mode,
            'reason' => $decision->reason,
            'ip' => $request->ip,
            'client' => $decision->clientKey,
            'method' => $request->method,
            'uri' => self::cut($request->uri, 400),
            'host' => self::cut($request->host(), 100),
            'ua' => self::cut($request->userAgent(), 200),
            'request_score' => round($decision->requestScore, 1),
            'client_score' => round($decision->clientScore, 1),
            'retry_after' => $decision->retryAfter,
            'signals' => array_map(static fn ($s) => $s->toArray(), array_slice($decision->signals, 0, 12)),
        ] + $extra;
        $this->write($entry);
    }

    /** @param array<string, mixed> $entry */
    public function write(array $entry): void
    {
        $file = $this->dir . '/guardian-' . date('Y-m-d') . '.log.php';
        try {
            StorageDirectory::prepare($this->dir);
        } catch (\Throwable) {
            return;
        }
        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
        $new = !is_file($file);
        $fh = @fopen($file, 'ab');
        if ($fh === false) {
            return;
        }
        if (flock($fh, LOCK_EX)) {
            if ($new || filesize($file) === 0) {
                fwrite($fh, self::PREAMBLE);
            }
            fwrite($fh, $line);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
        if ($new) {
            $this->rotate();
        }
    }

    /**
     * Read events, newest last.
     *
     * @return \Generator<int, array<string, mixed>>
     */
    public function read(?int $days = null): \Generator
    {
        $files = glob($this->dir . '/guardian-*.log.php') ?: [];
        sort($files);
        if ($days !== null) {
            $files = array_slice($files, -max(1, $days));
        }
        foreach ($files as $file) {
            $fh = @fopen($file, 'rb');
            if ($fh === false) {
                continue;
            }
            while (($line = fgets($fh)) !== false) {
                if ($line === self::PREAMBLE || trim($line) === '') {
                    continue;
                }
                $data = json_decode($line, true);
                if (is_array($data)) {
                    yield $data;
                }
            }
            fclose($fh);
        }
    }

    public function rotate(): int
    {
        $removed = 0;
        $cutoff = date('Y-m-d', time() - $this->retentionDays * 86400);
        foreach (glob($this->dir . '/guardian-*.log.php') ?: [] as $file) {
            if (preg_match('/guardian-(\d{4}-\d{2}-\d{2})\.log\.php$/', $file, $m) && $m[1] < $cutoff && @unlink($file)) {
                $removed++;
            }
        }

        return $removed;
    }

    private static function cut(string $s, int $max): string
    {
        $s = preg_replace('/[\x00-\x1F\x7F]/', '·', $s) ?? '';

        return strlen($s) > $max ? substr($s, 0, $max) . '…' : $s;
    }
}
