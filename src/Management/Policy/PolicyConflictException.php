<?php

declare(strict_types=1);

namespace Guardian\Management\Policy;

/** Someone saved the policy since the editor loaded it. */
final class PolicyConflictException extends \RuntimeException
{
    public function __construct(public readonly int $currentRevision)
    {
        parent::__construct("The policy was changed meanwhile (now at revision {$currentRevision}); reload and apply your change again");
    }
}
