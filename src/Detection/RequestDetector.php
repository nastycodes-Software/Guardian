<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Http\Request;

/** Inspects request-level properties (method, path, headers, uploads, ...). */
interface RequestDetector
{
    /** @return list<Signal> */
    public function inspectRequest(Request $request): array;
}
