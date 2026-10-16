<?php

declare(strict_types=1);

namespace Guardian\Inspection;

/**
 * A single attacker-controllable value and where it came from.
 */
final class Input
{
    public const QUERY = 'query';
    public const BODY = 'body';
    public const COOKIE = 'cookie';
    public const HEADER = 'header';
    public const PATH = 'path';
    public const FILE = 'file';
    public const RAW = 'raw';

    public function __construct(
        public readonly string $source,  // one of the constants above
        public readonly string $name,    // parameter name / header name / dotted JSON path
        public readonly string $value,
        public readonly bool $isKey = false, // the value is a parameter *name*, not its content
    ) {
    }

    public function withValue(string $value): self
    {
        return new self($this->source, $this->name, $value, $this->isKey);
    }

    /** Location label used in signals, logs and exception rules, e.g. "query:id" or "body:user.email". */
    public function location(): string
    {
        return $this->source . ($this->name !== '' ? ':' . $this->name : '') . ($this->isKey ? '#key' : '');
    }
}
