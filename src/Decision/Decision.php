<?php

declare(strict_types=1);

namespace Guardian\Decision;

use Guardian\Detection\Signal;

/**
 * The outcome for one request, with everything needed to explain it.
 */
final class Decision
{
    /**
     * @param list<Signal> $signals
     * @param array<string, mixed> $context extra diagnostic data (rate counters, ban length...)
     */
    public function __construct(
        public readonly Action $action,
        public readonly string $reason,
        public readonly array $signals = [],
        public readonly float $requestScore = 0.0,
        public readonly float $clientScore = 0.0,
        public readonly string $incident = '',
        public readonly bool $enforced = true,
        public readonly int $retryAfter = 0,
        public readonly string $clientKey = '',
        public readonly array $context = [],
    ) {
    }

    /**
     * @param list<\Guardian\Detection\Signal> $signals
     * @param array<string, mixed> $context
     */
    public static function allow(string $reason = 'clean', array $signals = [], float $requestScore = 0.0, float $clientScore = 0.0, string $clientKey = '', array $context = []): self
    {
        return new self(Action::ALLOW, $reason, $signals, $requestScore, $clientScore, '', true, 0, $clientKey, $context);
    }

    public function isAllowed(): bool
    {
        return $this->action === Action::ALLOW || !$this->enforced;
    }

    public function withEnforced(bool $enforced): self
    {
        return new self($this->action, $this->reason, $this->signals, $this->requestScore, $this->clientScore, $this->incident, $enforced, $this->retryAfter, $this->clientKey, $this->context);
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'action' => $this->action->value,
            'enforced' => $this->enforced,
            'reason' => $this->reason,
            'incident' => $this->incident,
            'request_score' => round($this->requestScore, 1),
            'client_score' => round($this->clientScore, 1),
            'retry_after' => $this->retryAfter,
            'client' => $this->clientKey,
            'signals' => array_map(static fn (Signal $s): array => $s->toArray(), $this->signals),
            'context' => $this->context,
        ];
    }
}
