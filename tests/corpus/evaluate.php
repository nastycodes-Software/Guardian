<?php

declare(strict_types=1);

/*
 * Prints detection rate per attack class and every benign value that received any score
 * (not only blocked ones), for the tuning corpus and the held-out corpus.
 *
 *     php tests/corpus/evaluate.php
 */

require __DIR__ . '/../../src/autoload.php';
require __DIR__ . '/Corpus.php';

$sets = ['Tuning corpus' => ['attacks.txt', 'benign.txt'], 'Held-out corpus' => ['holdout-attacks.txt', 'holdout-benign.txt']];
foreach ($sets as $title => [$attackFile, $benignFile]) {
    $r = Guardian\Tests\Corpus\Corpus::evaluate(null, $attackFile, $benignFile);
    echo "== {$title} ==\nDetection (single request reaches the block threshold):\n";
    $total = [0, 0];
    foreach ($r['detected'] as $cat => [$hit, $all]) {
        printf("  %-10s %3d / %3d  (%5.1f%%)\n", $cat, $hit, $all, 100 * $hit / max(1, $all));
        $total[0] += $hit;
        $total[1] += $all;
    }
    printf("  %-10s %3d / %3d  (%5.1f%%)\n", 'TOTAL', $total[0], $total[1], 100 * $total[0] / max(1, $total[1]));
    if ($r['missed'] !== []) {
        echo "Missed:\n  " . implode("\n  ", $r['missed']) . "\n";
    }
    $blocked = array_filter($r['false_positives'], static fn ($l) => (float) preg_replace('/.*\(score (\d+).*/', '$1', $l) >= 70);
    printf("Benign requests with any score: %d of %d (blocked: %d)\n", count($r['false_positives']), $r['benign_total'], count($blocked));
    foreach ($r['false_positives'] as $fp) {
        echo "  {$fp}\n";
    }
    echo "\n";
}