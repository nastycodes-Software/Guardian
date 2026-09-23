<?php

declare(strict_types=1);

namespace Guardian\Analysis;

use Guardian\Detection\Signal;

/** Result of inspecting one request. */
final class Analysis
{
    /** @param list<Signal> $signals sorted by score, strongest first */
    public function __construct(
        public readonly array $signals,
        public readonly float $score,
        public readonly int $inputCount,
        public readonly float $durationMs,
    ) {
    }

    /** @return list<string> */
    public function categories(): array
    {
        return array_values(array_unique(array_map(static fn (Signal $s): string => $s->category, $this->signals)));
    }

    public function top(): ?Signal
    {
        return $this->signals[0] ?? null;
    }

    public function hasAttack(): bool
    {
        foreach ($this->signals as $s) {
            if ($s->isAttack()) {
                return true;
            }
        }

        return false;
    }
}
