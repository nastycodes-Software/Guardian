<?php

declare(strict_types=1);

namespace Guardian\Detection;

/**
 * One explainable piece of evidence. Scores are on a 0-100 scale where 100 means
 * "this alone is conclusive"; the decision engine aggregates them.
 */
final class Signal
{
    public function __construct(
        public readonly string $id,        // stable rule id, e.g. "sqli.union"
        public readonly string $category,  // sqli, xss, traversal, command, code, ssrf, ...
        public readonly float $score,
        public readonly string $message,   // human explanation
        public readonly string $location = '', // e.g. "query:id", "header:user-agent", "path"
        public readonly string $evidence = '', // sanitized excerpt of the matched input
    ) {
    }

    public function withScore(float $score): self
    {
        return new self($this->id, $this->category, $score, $this->message, $this->location, $this->evidence);
    }

    public function withLocation(string $location, string $evidence): self
    {
        return new self($this->id, $this->category, $this->score, $this->message, $location, $evidence);
    }

    /** @return array{id: string, category: string, score: float, message: string, location: string, evidence: string} */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'category' => $this->category,
            'score' => round($this->score, 1),
            'message' => $this->message,
            'location' => $this->location,
            'evidence' => $this->evidence,
        ];
    }

    /** Categories that represent an attempt to exploit the application. */
    public const ATTACK_CATEGORIES = ['sqli', 'xss', 'traversal', 'command', 'code', 'ssrf', 'xxe', 'crlf', 'nosql', 'upload'];

    public function isAttack(): bool
    {
        return in_array($this->category, self::ATTACK_CATEGORIES, true);
    }

    /** Produce a short, log-safe excerpt around an offset. */
    public static function excerpt(string $value, int $offset = 0, int $length = 120): string
    {
        $start = max(0, $offset - 20);
        $cut = substr($value, $start, $length);
        $cut = preg_replace('/[\x00-\x1F\x7F]/', '·', $cut) ?? '';
        if (!mb_check_encoding($cut, 'UTF-8')) {
            $cut = mb_convert_encoding($cut, 'UTF-8', 'UTF-8');
        }

        return ($start > 0 ? '…' : '') . $cut . (strlen($value) > $start + $length ? '…' : '');
    }
}
