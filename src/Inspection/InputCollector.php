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
    private int $oversized = 0;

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
        $this->oversized = 0;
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
                $this->add(new Input(Input::RAW, $request->contentType() ?: 'body', $request->rawBody));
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

    private function add(Input $input): void
    {
        if (count($this->inputs) >= $this->max) {
            $this->truncated = true;

            return;
        }
        $len = strlen($input->value);
        if ($len > $this->maxLength) {
            // Inspect head and tail windows so padding cannot push a payload out of view.
            $this->oversized++;
            $half = intdiv($this->maxLength, 2);
            $input = new Input($input->source, $input->name, substr($input->value, 0, $half) . "\n" . substr($input->value, -$half), $input->isKey);
        }
        $this->inputs[] = $input;
    }
}
