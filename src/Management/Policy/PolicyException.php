<?php

declare(strict_types=1);

namespace Guardian\Management\Policy;

/**
 * A policy document was rejected. Carries every problem found, keyed by the field it concerns,
 * so a user interface can show them next to the right inputs.
 */
final class PolicyException extends \InvalidArgumentException
{
    /** @param array<string, string> $errors field => message */
    public function __construct(public readonly array $errors, string $message = '')
    {
        parent::__construct($message !== '' ? $message : 'Invalid policy: ' . implode('; ', array_map(
            static fn (string $field, string $error): string => "{$field}: {$error}",
            array_keys($errors),
            $errors,
        )));
    }
}
