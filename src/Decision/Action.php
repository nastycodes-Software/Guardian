<?php

declare(strict_types=1);

namespace Guardian\Decision;

enum Action: string
{
    case ALLOW = 'allow';
    case CHALLENGE = 'challenge';
    case THROTTLE = 'throttle';
    case BLOCK = 'block';
    case BAN = 'ban';

    public function interrupts(): bool
    {
        return $this !== self::ALLOW;
    }
}
