<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * NoSQL operator injection. PHP turns "user[$ne]=x" into an array with a "$ne" key, which a
 * MongoDB driver happily interprets as a query operator; JSON bodies can do the same.
 */
final class NoSqlDetector implements InputDetector
{
    private const OPERATORS = '\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|not|nor|elemMatch|function|accumulator|jsonSchema|size|type|mod|text|all)';

    public function inspect(Input $input, string $value): array
    {
        if (!$input->isKey && (str_contains($value, 'this.') || stripos($value, 'sleep') !== false)
            && preg_match('/(?:this\.\w+|db\.\w+\.find|sleep\s*\(\s*\d+\s*\))\s*(?:[=!<>]=?|;|\))/i', $value, $m, PREG_OFFSET_CAPTURE)
            && preg_match('/[\'"]\s*(?:;|\|\||&&)/', $value)) {
            return [new Signal('nosql.js_injection', 'nosql', 75.0, 'Server-side JavaScript injection into a NoSQL query', $input->location(), Signal::excerpt($value, (int) $m[0][1]))];
        }
        if (!str_contains($value, '$')) {
            return [];
        }
        if ($input->isKey && preg_match('/^' . self::OPERATORS . '$/D', $value)) {
            $dangerous = in_array($value, ['$where', '$function', '$accumulator', '$expr'], true);

            return [new Signal('nosql.operator', 'nosql', $dangerous ? 90.0 : 70.0, "NoSQL query operator {$value} supplied as a parameter key", $input->location(), $value)];
        }
        if (!$input->isKey && preg_match('/[{,]\s*["\']?' . self::OPERATORS . '["\']?\s*:/', $value, $m, PREG_OFFSET_CAPTURE)) {
            $exec = preg_match('/["\']?\$(?:where|function|accumulator)["\']?\s*:/', $value) === 1;

            return [new Signal('nosql.operator', 'nosql', $exec ? 85.0 : 60.0, $exec ? 'NoSQL server-side JavaScript operator embedded in a value' : 'NoSQL query operator embedded in a value', $input->location(), Signal::excerpt($value, (int) $m[0][1]))];
        }

        return [];
    }
}
