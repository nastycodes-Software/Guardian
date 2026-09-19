<?php

declare(strict_types=1);

namespace Guardian\Detection\Sql;

/**
 * A forgiving, dialect-agnostic SQL tokenizer. It never fails: anything it cannot
 * classify becomes an UNKNOWN token. Covers MySQL/MariaDB, PostgreSQL, SQLite, MSSQL
 * and Oracle lexical quirks that matter for injection analysis (versioned comments,
 * charset introducers, doubled quotes, backslash escapes, @variables).
 */
final class SqlLexer
{
    public const STRING = 's';
    public const NUMBER = 'n';
    public const KEYWORD = 'k';
    public const FUNC = 'f';
    public const IDENT = 'i';
    public const OPERATOR = 'o';
    public const LOGIC = '&';
    public const COMMENT = 'c';
    public const LPAREN = '(';
    public const RPAREN = ')';
    public const COMMA = ',';
    public const SEMICOLON = ';';
    public const VARIABLE = 'v';
    public const UNKNOWN = '?';

    /** @var array<string, true> */
    private const KEYWORDS = [
        'SELECT' => true, 'UNION' => true, 'ALL' => true, 'DISTINCT' => true, 'FROM' => true, 'WHERE' => true,
        'INSERT' => true, 'INTO' => true, 'VALUES' => true, 'UPDATE' => true, 'SET' => true, 'DELETE' => true,
        'DROP' => true, 'CREATE' => true, 'ALTER' => true, 'TABLE' => true, 'DATABASE' => true, 'SCHEMA' => true,
        'TRUNCATE' => true, 'EXEC' => true, 'EXECUTE' => true, 'DECLARE' => true, 'SHUTDOWN' => true,
        'GRANT' => true, 'REVOKE' => true, 'ORDER' => true, 'GROUP' => true, 'BY' => true, 'HAVING' => true,
        'LIMIT' => true, 'OFFSET' => true, 'PROCEDURE' => true, 'WAITFOR' => true, 'DELAY' => true,
        'NULL' => true, 'TRUE' => true, 'FALSE' => true, 'CASE' => true, 'WHEN' => true, 'THEN' => true,
        'ELSE' => true, 'END' => true, 'AS' => true, 'JOIN' => true, 'EXISTS' => true, 'OUTFILE' => true,
        'DUMPFILE' => true, 'COPY' => true, 'LOAD' => true, 'ATTACH' => true, 'PRAGMA' => true,
    ];

    /** @var array<string, true> */
    private const LOGIC_WORDS = ['AND' => true, 'OR' => true, 'XOR' => true];

    /** @var array<string, true> */
    private const OPERATOR_WORDS = [
        'NOT' => true, 'LIKE' => true, 'RLIKE' => true, 'REGEXP' => true, 'IS' => true, 'IN' => true,
        'BETWEEN' => true, 'DIV' => true, 'MOD' => true, 'SOUNDS' => true, 'COLLATE' => true, 'ILIKE' => true,
        'GLOB' => true,
    ];

    /**
     * @return list<array{0: string, 1: string, 2?: bool}> [type, value (upper-cased for words), closed (strings)]
     */
    public static function tokenize(string $s, int $limit = 400): array
    {
        $tokens = [];
        $n = strlen($s);
        $i = 0;
        while ($i < $n && count($tokens) < $limit) {
            $c = $s[$i];
            $o = ord($c);

            if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r" || $c === "\v" || $c === "\f" || $o === 0 || $o === 0xA0) {
                $i++;
                continue;
            }
            $next = $s[$i + 1] ?? '';

            // Comments
            if (($c === '-' && $next === '-') || $c === '#') {
                $tokens[] = [self::COMMENT, $c === '#' ? '#' : '--'];
                $eol = strpos($s, "\n", $i);
                $i = $eol === false ? $n : $eol + 1;
                continue;
            }
            if ($c === '/' && $next === '*') {
                if (($s[$i + 2] ?? '') === '!') {
                    // MySQL executable comment /*!50000 ... */: the content is code.
                    $i += 3;
                    while ($i < $n && ctype_digit($s[$i])) {
                        $i++;
                    }
                    continue;
                }
                $end = strpos($s, '*/', $i + 2);
                $tokens[] = [self::COMMENT, '/*'];
                $i = $end === false ? $n : $end + 2;
                continue;
            }
            if ($c === '*' && $next === '/') {
                $i += 2; // closing a versioned comment
                continue;
            }

            // Strings and quoted identifiers
            if ($c === "'" || $c === '"') {
                [$value, $i, $closed] = self::readString($s, $i, $c);
                $tokens[] = [self::STRING, $value, $closed];
                continue;
            }
            if ($c === '`') {
                $end = strpos($s, '`', $i + 1);
                $tokens[] = [self::IDENT, strtoupper(substr($s, $i + 1, ($end === false ? $n : $end) - $i - 1))];
                $i = $end === false ? $n : $end + 1;
                continue;
            }

            // Numbers
            if (ctype_digit($c) || ($c === '.' && ctype_digit($next))) {
                preg_match('/\G(?:0x[0-9a-f]+|0b[01]+|\d*\.?\d+(?:e[+-]?\d+)?)/Ai', $s, $m, 0, $i);
                $len = strlen($m[0] ?? '') ?: 1;
                // "1abc" is an identifier in SQL, keep it as such
                if ($i + $len < $n && (ctype_alpha($s[$i + $len]) || $s[$i + $len] === '_')) {
                    preg_match('/\G[\w$\x80-\xff]+/A', $s, $m, 0, $i);
                    $tokens[] = [self::IDENT, strtoupper($m[0])];
                    $i += strlen($m[0]);
                    continue;
                }
                $tokens[] = [self::NUMBER, substr($s, $i, $len)];
                $i += $len;
                continue;
            }

            // Variables (@x, @@version)
            if ($c === '@') {
                preg_match('/\G@@?[\w$.]*/A', $s, $m, 0, $i);
                $tokens[] = [self::VARIABLE, strtoupper($m[0])];
                $i += max(1, strlen($m[0]));
                continue;
            }

            // Words
            if (ctype_alpha($c) || $c === '_' || $c === '$' || $o >= 0x80) {
                preg_match('/\G[\w$\x80-\xff]+(?:\.[\w$\x80-\xff]+)*/A', $s, $m, 0, $i);
                $word = $m[0];
                $i += strlen($word);
                $upper = strtoupper($word);
                // Charset introducers / typed literals: N'..', X'..', B'..', _utf8'..', E'..'
                $q = $s[$i] ?? '';
                if (($q === "'" || $q === '"') && (in_array($upper, ['N', 'X', 'B', 'E', 'U&'], true) || $word[0] === '_')) {
                    [$value, $i, $closed] = self::readString($s, $i, $q);
                    $tokens[] = [self::STRING, $value, $closed];
                    continue;
                }
                if (isset(self::LOGIC_WORDS[$upper])) {
                    $tokens[] = [self::LOGIC, $upper];
                } elseif (isset(self::OPERATOR_WORDS[$upper])) {
                    $tokens[] = [self::OPERATOR, $upper];
                } elseif (isset(self::KEYWORDS[$upper])) {
                    $tokens[] = [self::KEYWORD, $upper];
                } elseif (self::followedByParen($s, $i)) {
                    $tokens[] = [self::FUNC, $upper];
                } else {
                    $tokens[] = [self::IDENT, $upper];
                }
                continue;
            }

            // Operators and punctuation
            $three = substr($s, $i, 3);
            $two = substr($s, $i, 2);
            if ($three === '<=>') {
                $tokens[] = [self::OPERATOR, $three];
                $i += 3;
                continue;
            }
            if ($two === '||' || $two === '&&') {
                $tokens[] = [self::LOGIC, $two];
                $i += 2;
                continue;
            }
            if (in_array($two, ['<=', '>=', '<>', '!=', ':=', '<<', '>>', '==', '!<', '!>', '::'], true)) {
                $tokens[] = [self::OPERATOR, $two];
                $i += 2;
                continue;
            }
            switch ($c) {
                case '(':
                    $tokens[] = [self::LPAREN, '('];
                    break;
                case ')':
                    $tokens[] = [self::RPAREN, ')'];
                    break;
                case ',':
                    $tokens[] = [self::COMMA, ','];
                    break;
                case ';':
                    $tokens[] = [self::SEMICOLON, ';'];
                    break;
                case '=': case '<': case '>': case '!': case '|': case '&': case '^': case '~':
                case '+': case '-': case '*': case '/': case '%': case ':': case '.':
                    $tokens[] = [self::OPERATOR, $c];
                    break;
                default:
                    $tokens[] = [self::UNKNOWN, $c];
            }
            $i++;
        }

        return $tokens;
    }

    /**
     * @return array{0: string, 1: int, 2: bool} [content, position after the string, closed]
     */
    private static function readString(string $s, int $i, string $quote): array
    {
        $n = strlen($s);
        $j = $i + 1;
        while ($j < $n) {
            $ch = $s[$j];
            if ($ch === '\\') {
                $j += 2;
                continue;
            }
            if ($ch === $quote) {
                if (($s[$j + 1] ?? '') === $quote) {
                    $j += 2;
                    continue;
                }

                return [substr($s, $i + 1, $j - $i - 1), $j + 1, true];
            }
            $j++;
        }

        return [substr($s, $i + 1), $n, false];
    }

    private static function followedByParen(string $s, int $i): bool
    {
        $n = strlen($s);
        while ($i < $n) {
            $c = $s[$i];
            if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r") {
                $i++;
                continue;
            }
            if ($c === '/' && ($s[$i + 1] ?? '') === '*') {
                $end = strpos($s, '*/', $i + 2);
                if ($end === false) {
                    return false;
                }
                $i = $end + 2;
                continue;
            }

            return $c === '(';
        }

        return false;
    }

    /**
     * Offsets at which the input would terminate an enclosing string literal delimited
     * by $quote, under both backslash-escaping (MySQL) and standard SQL semantics.
     *
     * @return list<int> offsets just after the breaking quote
     */
    public static function breakoutOffsets(string $s, string $quote): array
    {
        if (!str_contains($s, $quote)) {
            return [];
        }
        $offsets = [];
        foreach ([true, false] as $backslashEscapes) {
            $n = strlen($s);
            for ($j = 0; $j < $n; $j++) {
                $ch = $s[$j];
                if ($backslashEscapes && $ch === '\\') {
                    $j++;
                    continue;
                }
                if ($ch === $quote) {
                    if (($s[$j + 1] ?? '') === $quote) {
                        $j++;
                        continue;
                    }
                    $offsets[] = $j + 1;
                    break;
                }
            }
        }

        return array_values(array_unique($offsets));
    }
}
