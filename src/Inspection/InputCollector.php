<?php

declare(strict_types=1);

namespace Guardian\Inspection;

use Guardian\Config;
use Guardian\Http\Request;

/**
 * Flattens every attacker-controllable part of a request into a list of {@see Input}s,
 * honouring the inspection limits that protect Guardian itself from resource exhaustion.
 */
final class InputCollector
{
    /** @var list<Input> */
    private array $inputs = [];
    private int $max;
    private int $maxLength;
    private bool $keys;
    private bool $truncated = false;
    private bool $incomplete = false;
    private int $oversized = 0;
    private int $scanBudget = 0;

    public function __construct(private readonly Config $config)
    {
        $this->max = max(1, $config->int('inspect.max_inputs'));
        $this->maxLength = max(256, $config->int('inspect.max_value_length'));
        $this->keys = $config->bool('inspect.keys');
    }

    /** @return list<Input> */
    public function collect(Request $request): array
    {
        $this->inputs = [];
        $this->truncated = false;
        $this->incomplete = false;
        $this->oversized = 0;
        $this->scanBudget = max($this->maxLength, $this->config->int('inspect.max_scan_bytes'));
        $c = $this->config;

        if ($c->bool('inspect.path') && $request->path !== '/') {
            $this->add(new Input(Input::PATH, '', $request->path));
        }
        if ($c->bool('inspect.query')) {
            $this->walk(Input::QUERY, $request->query, '');
        }
        if ($c->bool('inspect.body')) {
            $this->walk(Input::BODY, $request->body, '');
            if ($request->rawBody !== '' && $request->body === []) {
                $binary = self::isBinaryMedia($request->contentType());
                $this->add(new Input(Input::RAW, $request->contentType() ?: 'body', $request->rawBody), $binary);
                // fromGlobals() reads one byte past the limit, so a longer body is detectable.
                if (!$binary && strlen($request->rawBody) > max(1, $c->int('inspect.max_body_bytes'))) {
                    $this->incomplete = true;
                }
            }
        }
        if ($c->bool('inspect.cookies')) {
            $this->walk(Input::COOKIE, $request->cookies, '');
        }
        foreach ($c->list('inspect.headers') as $name) {
            $name = strtolower((string) $name);
            if (isset($request->headers[$name]) && $request->headers[$name] !== '') {
                $this->add(new Input(Input::HEADER, $name, $request->headers[$name]));
            }
        }
        if ($c->bool('inspect.files')) {
            foreach ($request->files as $file) {
                $this->add(new Input(Input::FILE, $file['field'], $file['name']));
            }
        }

        return $this->inputs;
    }

    public function wasTruncated(): bool
    {
        return $this->truncated;
    }

    /** Part of an over-long value or body was not inspected (inspect.max_scan_bytes / max_body_bytes). */
    public function wasIncomplete(): bool
    {
        return $this->incomplete;
    }

    public function oversizedCount(): int
    {
        return $this->oversized;
    }

    /** @param array<mixed> $data */
    private function walk(string $source, array $data, string $prefix, int $depth = 0): void
    {
        if ($depth > 32) {
            return;
        }
        foreach ($data as $key => $value) {
            $key = (string) $key;
            $name = $prefix === '' ? $key : ($source === Input::BODY && !ctype_digit($key) ? $prefix . '.' . $key : $prefix . '[' . $key . ']');
            if ($this->keys && $key !== '' && !ctype_digit($key) && !preg_match('/^[\w.\-]+$/D', $key)) {
                $this->add(new Input($source, $name, $key, true));
            }
            if (is_array($value)) {
                $this->walk($source, $value, $name, $depth + 1);
            } elseif (is_string($value)) {
                if ($value !== '') {
                    $this->add(new Input($source, $name, $value));
                }
            } elseif (is_int($value) || is_float($value)) {
                continue; // typed JSON numbers cannot carry a payload
            } elseif (is_bool($value) || $value === null) {
                continue;
            }
        }
    }

    /**
     * Values longer than max_value_length are inspected completely, in overlapping windows, up to
     * a per-request budget (inspect.max_scan_bytes). Inspecting only the head and tail would let
     * padding on both sides hide a payload in the middle. Past the budget the tail is still
     * inspected and the request is flagged as incompletely inspected.
     *
     * Binary media bodies (images, archives, ...) keep head and tail windows only: their middle
     * is not text a detector could judge, and scanning it would only cost time.
     */
    private function add(Input $input, bool $binary = false): void
    {
        $len = strlen($input->value);
        if ($len <= $this->maxLength) {
            $this->push($input);

            return;
        }
        $this->oversized++;
        $half = intdiv($this->maxLength, 2);
        if ($binary) {
            $this->push($input->withValue(substr($input->value, 0, $half) . "\n" . substr($input->value, -$half)));

            return;
        }
        $overlap = min(4096, intdiv($this->maxLength, 4));
        $step = $this->maxLength - $overlap;
        for ($offset = 0; $offset < $len; $offset += $step) {
            $window = substr($input->value, $offset, $this->maxLength);
            $cost = strlen($window) - ($offset > 0 ? $overlap : 0); // bytes not inspected yet
            if ($cost > $this->scanBudget) {
                $this->incomplete = true;
                $this->push($input->withValue(substr($input->value, -$this->maxLength)));

                return;
            }
            $this->scanBudget -= $cost;
            if (!$this->push($input->withValue($window)) || $offset + $this->maxLength >= $len) {
                return;
            }
        }
    }

    private function push(Input $input): bool
    {
        if (count($this->inputs) >= $this->max) {
            $this->truncated = true;

            return false;
        }
        $this->inputs[] = $input;

        return true;
    }

    private static function isBinaryMedia(string $contentType): bool
    {
        return preg_match('#^(?:image|audio|video|font)/|^application/(?:octet-stream|pdf|zip|gzip|x-gzip|x-tar|x-7z-compressed|x-rar-compressed|vnd\.rar|wasm)$#', $contentType) === 1
            && !str_ends_with($contentType, '+xml'); // image/svg+xml is script-capable markup
    }
}
