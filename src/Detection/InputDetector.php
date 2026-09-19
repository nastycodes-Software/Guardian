<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * Inspects one decoded input value (parameter, cookie, header, path segment...).
 * Implementations must be stateless and fast: they run on every input of every request.
 */
interface InputDetector
{
    /**
     * @param string $value one normalization variant of $input->value
     * @return list<Signal>
     */
    public function inspect(Input $input, string $value): array;
}
