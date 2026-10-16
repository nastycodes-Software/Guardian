<?php

declare(strict_types=1);

namespace Guardian\Analysis;

use Guardian\Config;
use Guardian\Detection\BotDetector;
use Guardian\Detection\CodeInjectionDetector;
use Guardian\Detection\CommandInjectionDetector;
use Guardian\Detection\CrlfDetector;
use Guardian\Detection\InputDetector;
use Guardian\Detection\NoSqlDetector;
use Guardian\Detection\ProtocolDetector;
use Guardian\Detection\ReconDetector;
use Guardian\Detection\RequestDetector;
use Guardian\Detection\RuleDetector;
use Guardian\Detection\Signal;
use Guardian\Detection\SqlInjectionDetector;
use Guardian\Detection\SsrfDetector;
use Guardian\Detection\TraversalDetector;
use Guardian\Detection\UploadDetector;
use Guardian\Detection\XssDetector;
use Guardian\Http\IpUtils;
use Guardian\Http\Request;
use Guardian\Inspection\InputCollector;
use Guardian\Inspection\Normalizer;
use Guardian\Support\Glob;

/**
 * Runs every detector over a request and turns raw evidence into a scored, explainable result:
 * normalization variants, evasion detection, de-duplication, exceptions and weights.
 */
final class Analyzer
{
    /** @var list<InputDetector> */
    private array $inputDetectors = [];
    /** @var list<RequestDetector> */
    private array $requestDetectors = [];
    private RuleDetector $rules;
    private InputCollector $collector;

    public function __construct(private readonly Config $config)
    {
        $enabled = static fn (string $name): bool => (bool) $config->get('detectors.' . $name, true);
        $map = [
            'sqli' => SqlInjectionDetector::class,
            'xss' => XssDetector::class,
            'traversal' => TraversalDetector::class,
            'command' => CommandInjectionDetector::class,
            'code' => CodeInjectionDetector::class,
            'ssrf' => SsrfDetector::class,
            'crlf' => CrlfDetector::class,
            'nosql' => NoSqlDetector::class,
        ];
        foreach ($map as $name => $class) {
            if ($enabled($name)) {
                $this->inputDetectors[] = new $class();
            }
        }
        if ($enabled('protocol')) {
            $this->requestDetectors[] = new ProtocolDetector($config);
        }
        if ($enabled('recon')) {
            $this->requestDetectors[] = new ReconDetector($config);
        }
        if ($enabled('bot')) {
            $this->requestDetectors[] = new BotDetector();
        }
        if ($enabled('upload')) {
            $this->requestDetectors[] = new UploadDetector();
        }
        foreach ($config->list('detectors_extra') as $extra) {
            $instance = is_string($extra) && class_exists($extra) ? new $extra() : $extra;
            if ($instance instanceof InputDetector) {
                $this->inputDetectors[] = $instance;
            }
            if ($instance instanceof RequestDetector) {
                $this->requestDetectors[] = $instance;
            }
        }
        $this->rules = new RuleDetector($config->list('rules'));
        $this->collector = new InputCollector($config);
    }

    public function addDetector(InputDetector|RequestDetector $detector): void
    {
        if ($detector instanceof InputDetector) {
            $this->inputDetectors[] = $detector;
        }
        if ($detector instanceof RequestDetector) {
            $this->requestDetectors[] = $detector;
        }
    }

    public function analyze(Request $request): Analysis
    {
        $start = hrtime(true);
        $signals = [];
        $inputs = $this->collector->collect($request);

        foreach ($inputs as $input) {
            $variants = Normalizer::variants($input->value);
            $rawIds = [];
            foreach ($variants as $k => $variant) {
                foreach ($this->inputDetectors as $detector) {
                    foreach ($detector->inspect($input, $variant) as $signal) {
                        if ($k === 0) {
                            $rawIds[$signal->id] = true;
                        } elseif (!isset($rawIds[$signal->id]) && $signal->isAttack() && $signal->score >= 50) {
                            // The payload only becomes visible after decoding layers the application
                            // would not normally need: deliberate filter evasion.
                            $signals[] = new Signal('evasion.encoding', 'evasion', 20.0, 'Attack payload hidden behind extra encoding (' . $signal->id . ')', $input->location(), Signal::excerpt($input->value));
                        }
                        $signals[] = $signal;
                    }
                }
            }
        }
        foreach ($this->requestDetectors as $detector) {
            foreach ($detector->inspectRequest($request) as $signal) {
                $signals[] = $signal;
            }
        }
        foreach ($this->rules->evaluate($request, $inputs) as $signal) {
            $signals[] = $signal;
        }
        if ($this->collector->wasTruncated()) {
            $signals[] = new Signal('protocol.too_many_inputs', 'protocol', 30.0, 'More parameters than the inspection limit (inspect.max_inputs)', 'request');
        }
        if ($this->collector->wasIncomplete()) {
            $signals[] = new Signal('protocol.inspection_limit', 'protocol', 30.0, 'Request content larger than the inspection limits (inspect.max_body_bytes, inspect.max_scan_bytes); part of it was not inspected', 'request');
        }

        $signals = $this->applyExceptions($request, $this->dedupe($signals));
        $signals = $this->applyWeights($signals);
        usort($signals, static fn (Signal $a, Signal $b): int => $b->score <=> $a->score);

        return new Analysis($signals, self::score($signals), count($inputs), (hrtime(true) - $start) / 1e6);
    }

    /**
     * Aggregate: the strongest signal per category, summed across categories. Several hits of
     * the same attack class count once; different classes reinforce each other.
     *
     * @param list<Signal> $signals
     */
    public static function score(array $signals): float
    {
        $byCategory = [];
        foreach ($signals as $s) {
            $byCategory[$s->category] = max($byCategory[$s->category] ?? 0.0, $s->score);
        }

        return (float) array_sum($byCategory);
    }

    /**
     * @param list<Signal> $signals
     * @return list<Signal>
     */
    private function dedupe(array $signals): array
    {
        $best = [];
        foreach ($signals as $s) {
            $key = $s->id . '|' . $s->location;
            if (!isset($best[$key]) || $s->score > $best[$key]->score) {
                $best[$key] = $s;
            }
        }

        return array_values($best);
    }

    /**
     * @param list<Signal> $signals
     * @return list<Signal>
     */
    private function applyExceptions(Request $request, array $signals): array
    {
        $exceptions = $this->config->list('exceptions');
        if ($exceptions === [] || $signals === []) {
            return $signals;
        }
        $active = [];
        foreach ($exceptions as $ex) {
            if (!is_array($ex)) {
                continue;
            }
            if (isset($ex['path']) && !$request->pathMatches((string) $ex['path'], true)) {
                continue;
            }
            if (isset($ex['methods']) && !in_array($request->method, array_map('strtoupper', (array) $ex['methods']), true)) {
                continue;
            }
            if (isset($ex['ips']) && !IpUtils::inRanges($request->ip, (array) $ex['ips'])) {
                continue;
            }
            $active[] = $ex;
        }
        if ($active === []) {
            return $signals;
        }

        return array_values(array_filter($signals, static function (Signal $s) use ($active): bool {
            foreach ($active as $ex) {
                $sigOk = !isset($ex['signals']) || Glob::any((array) $ex['signals'], $s->id);
                $inOk = !isset($ex['inputs']) || Glob::any((array) $ex['inputs'], $s->location);
                if ($sigOk && $inOk) {
                    return false;
                }
            }

            return true;
        }));
    }

    /**
     * @param list<Signal> $signals
     * @return list<Signal>
     */
    private function applyWeights(array $signals): array
    {
        $weights = (array) $this->config->get('weights', []);
        if ($weights === []) {
            return $signals;
        }
        $out = [];
        foreach ($signals as $s) {
            $factor = 1.0;
            foreach ($weights as $pattern => $w) {
                if (Glob::match((string) $pattern, $s->id)) {
                    $factor = (float) $w;
                }
            }
            if ($factor > 0) {
                $out[] = $factor === 1.0 ? $s : $s->withScore($s->score * $factor);
            }
        }

        return $out;
    }
}
