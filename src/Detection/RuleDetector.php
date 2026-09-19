<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Http\IpUtils;
use Guardian\Http\Request;
use Guardian\Inspection\Input;
use Guardian\Support\Glob;

/**
 * Site-specific rules ("virtual patches") from configuration.
 *
 * Declarative rule (all given conditions must match):
 *   [
 *     'id'      => 'patch-cve-2024-1234',
 *     'message' => 'Exploit for vulnerable export endpoint',
 *     'score'   => 100,
 *     'path'    => '#^/admin/export#',        // regex on the decoded path
 *     'methods' => ['POST'],
 *     'ip'      => ['10.0.0.0/8'],            // client in any of these
 *     'not_ip'  => ['10.0.0.0/8'],            // client in none of these
 *     'input'   => 'query:file',              // glob on input locations, combined with 'match'
 *     'match'   => '/\.\./',                  // regex on the input value (any input if 'input' is omitted)
 *     'header'  => ['user-agent' => '/evil/i'],
 *   ]
 *
 * Callable rule: fn (Request $request): ?Signal  (or list<Signal>)
 */
final class RuleDetector implements RequestDetector
{
    /** @param list<mixed> $rules */
    public function __construct(private readonly array $rules)
    {
    }

    /**
     * @param list<Input> $inputs
     * @return list<Signal>
     */
    public function evaluate(Request $request, array $inputs): array
    {
        $out = [];
        foreach ($this->rules as $i => $rule) {
            if ($rule instanceof \Closure || (is_object($rule) && is_callable($rule))) {
                $result = $rule($request);
                foreach (is_array($result) ? $result : [$result] as $s) {
                    if ($s instanceof Signal) {
                        $out[] = $s;
                    }
                }
                continue;
            }
            if (!is_array($rule)) {
                continue;
            }
            $signal = $this->match($rule, (string) ($rule['id'] ?? 'rule-' . $i), $request, $inputs);
            if ($signal !== null) {
                $out[] = $signal;
            }
        }

        return $out;
    }

    public function inspectRequest(Request $request): array
    {
        return $this->evaluate($request, []);
    }

    /**
     * @param array<string, mixed> $rule
     * @param list<Input> $inputs
     */
    private function match(array $rule, string $id, Request $request, array $inputs): ?Signal
    {
        if (isset($rule['path']) && @preg_match((string) $rule['path'], $request->path) !== 1) {
            return null;
        }
        if (isset($rule['methods']) && !in_array($request->method, array_map('strtoupper', (array) $rule['methods']), true)) {
            return null;
        }
        if (isset($rule['ip']) && !IpUtils::inRanges($request->ip, (array) $rule['ip'])) {
            return null;
        }
        if (isset($rule['not_ip']) && IpUtils::inRanges($request->ip, (array) $rule['not_ip'])) {
            return null;
        }
        foreach ((array) ($rule['header'] ?? []) as $name => $regex) {
            if (@preg_match((string) $regex, $request->header((string) $name)) !== 1) {
                return null;
            }
        }
        $location = 'request';
        $evidence = $request->method . ' ' . Signal::excerpt($request->path, 0, 80);
        if (isset($rule['match'])) {
            $found = false;
            foreach ($inputs as $input) {
                if (isset($rule['input']) && !Glob::match((string) $rule['input'], $input->location())) {
                    continue;
                }
                if (@preg_match((string) $rule['match'], $input->value, $m, PREG_OFFSET_CAPTURE) === 1) {
                    $found = true;
                    $location = $input->location();
                    $evidence = Signal::excerpt($input->value, (int) $m[0][1]);
                    break;
                }
            }
            if (!$found) {
                return null;
            }
        } elseif (isset($rule['input'])) {
            $found = false;
            foreach ($inputs as $input) {
                if (Glob::match((string) $rule['input'], $input->location())) {
                    $found = true;
                    $location = $input->location();
                    break;
                }
            }
            if (!$found) {
                return null;
            }
        }

        return new Signal(
            'rule.' . $id,
            (string) ($rule['category'] ?? 'custom'),
            (float) ($rule['score'] ?? 100),
            (string) ($rule['message'] ?? "Custom rule {$id}"),
            $location,
            $evidence,
        );
    }
}
