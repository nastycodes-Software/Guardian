<?php

declare(strict_types=1);

namespace Guardian\Tests;

use Guardian\Tests\Corpus\Corpus;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Regression guard over the attack and benign corpora: every attack must be blocked by a
 * single request and no benign value may be blocked.
 */
final class CorpusTest extends TestCase
{
    /** @return iterable<string, array{0: string, 1: string}> */
    public static function sets(): iterable
    {
        yield 'tuning' => ['attacks.txt', 'benign.txt'];
        yield 'held-out' => ['holdout-attacks.txt', 'holdout-benign.txt'];
    }

    #[DataProvider('sets')]
    public function testCorpus(string $attacks, string $benign): void
    {
        $r = Corpus::evaluate(null, $attacks, $benign);
        self::assertSame([], $r['missed'], "Attacks not blocked:\n" . implode("\n", $r['missed']));
        $blocked = array_values(array_filter($r['false_positives'], static fn (string $l): bool => (float) preg_replace('/.*\(score (\d+(?:\.\d+)?).*/', '$1', $l) >= 70));
        self::assertSame([], $blocked, "Benign values blocked:\n" . implode("\n", $blocked));
    }
}
