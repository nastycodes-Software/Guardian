<?php

declare(strict_types=1);

namespace Guardian\Management\Events;

use Guardian\Management\Files;

/**
 * Reads Guardian's JSON-lines event log incrementally, from a cursor.
 *
 * The request path keeps appending to the daily log files exactly as before; consumers
 * (`guardian events`, which the desktop app polls for live events) pick up new lines from where
 * they stopped. Only
 * complete lines are consumed, so a line being written concurrently is read next time. Each
 * event gets a stable id derived from its file and offset, which lets a receiver drop
 * duplicates when a batch is delivered twice.
 */
final class EventReader
{
    public function __construct(private readonly string $dir)
    {
    }

    /**
     * @param array{file?: string, offset?: int}|null $cursor
     * @return array{events: list<array<string, mixed>>, cursor: array{file: string, offset: int}, more: bool}
     */
    public function read(?array $cursor, int $maxEvents = 1000, int $maxBytes = 2097152): array
    {
        $files = array_map('basename', glob($this->dir . '/guardian-*.log.php') ?: []);
        sort($files);
        $curFile = (string) ($cursor['file'] ?? '');
        $curOffset = (int) ($cursor['offset'] ?? 0);
        $events = [];
        $bytes = 0;
        $more = false;
        $position = ['file' => $curFile, 'offset' => $curOffset];
        foreach ($files as $file) {
            if ($curFile !== '' && strcmp($file, $curFile) < 0) {
                continue;
            }
            $offset = $file === $curFile ? $curOffset : 0;
            $path = $this->dir . '/' . $file;
            $size = @filesize($path);
            if ($size === false || $offset >= $size) {
                $position = ['file' => $file, 'offset' => max($offset, (int) $size)];
                continue;
            }
            $fh = @fopen($path, 'rb');
            if ($fh === false) {
                continue;
            }
            fseek($fh, $offset);
            $partial = false;
            while (true) {
                if (count($events) >= $maxEvents || $bytes >= $maxBytes) {
                    $more = true;
                    break;
                }
                $start = $offset;
                $line = fgets($fh);
                if ($line === false) {
                    break;
                }
                if (!str_ends_with($line, "\n")) {
                    $partial = true; // a line still being written: stay in this file
                    break;
                }
                $offset += strlen($line);
                $bytes += strlen($line);
                if ($line === Files::PREAMBLE || trim($line) === '') {
                    continue;
                }
                $data = json_decode($line, true);
                if (!is_array($data)) {
                    continue;
                }
                $data['_uid'] = substr(sha1($file . ':' . $start), 0, 20);
                $events[] = $data;
            }
            fclose($fh);
            $position = ['file' => $file, 'offset' => $offset];
            if ($more || $partial) {
                break;
            }
        }

        return ['events' => $events, 'cursor' => $position, 'more' => $more];
    }

    /**
     * The position after the last complete event, to follow only what comes next.
     *
     * @return array{file: string, offset: int}
     */
    public function end(): array
    {
        $files = array_map('basename', glob($this->dir . '/guardian-*.log.php') ?: []);
        sort($files);
        $last = end($files);
        if ($last === false) {
            return ['file' => '', 'offset' => 0];
        }
        $content = (string) @file_get_contents($this->dir . '/' . $last);
        $nl = strrpos($content, "\n");

        return ['file' => $last, 'offset' => $nl === false ? 0 : $nl + 1];
    }
}
