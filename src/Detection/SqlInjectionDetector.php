<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Detection\Sql\SqlLexer as L;
use Guardian\Inspection\Input;

/**
 * SQL injection detection by syntactic context analysis.
 *
 * Instead of matching keywords, the value is tokenized as SQL in each context an
 * application typically embeds it in:
 *
 *   - raw / numeric context   ... WHERE id = <value>
 *   - single-quoted context   ... WHERE name = '<value>'
 *   - double-quoted context   ... WHERE name = "<value>"
 *
 * For quoted contexts the analyzer locates where the value would terminate the string
 * literal ("breakout") and inspects what follows. Benign text such as "O'Reilly and sons"
 * breaks out into an identifier, which is harmless; an injection breaks out into logic,
 * comparisons, comments, stacked statements or subqueries. This keeps false positives
 * low on prose while catching obfuscated payloads that keyword lists miss.
 */
final class SqlInjectionDetector implements InputDetector
{
    private const GATE = '/[\'"`;=()#*\/|&<>!-]|\b(?:union|select|sleep|benchmark|waitfor|order|group|having|load_file|outfile|dumpfile|information_schema|xp_cmdshell|pg_sleep|extractvalue|updatexml)\b/i';

    private const COMPARISON = ['=', '<', '>', '<=', '>=', '<>', '!=', '<=>', '==', 'LIKE', 'RLIKE', 'REGEXP', 'IS', 'IN', 'ILIKE', 'GLOB', 'BETWEEN', 'SOUNDS'];

    private const SUSPICIOUS_FUNCS = [
        'ASCII', 'ORD', 'SUBSTRING', 'SUBSTR', 'MID', 'LENGTH', 'LEN', 'CHAR', 'CHR', 'HEX', 'UNHEX', 'CONCAT',
        'CONCAT_WS', 'GROUP_CONCAT', 'IF', 'IIF', 'IFNULL', 'COUNT', 'VERSION', 'DATABASE', 'USER', 'CURRENT_USER',
        'SYSTEM_USER', 'SLEEP', 'BENCHMARK', 'PG_SLEEP', 'EXTRACTVALUE', 'UPDATEXML', 'CAST', 'CONVERT',
        'DB_NAME', 'USER_NAME', 'LOAD_FILE', 'MAKE_SET', 'ELT', 'RANDOMBLOB', 'GTID_SUBSET', 'EXP', 'JSON_KEYS',
        'UTL_INADDR.GET_HOST_ADDRESS', 'DBMS_PIPE.RECEIVE_MESSAGE', 'SCHEMA', 'BIN', 'LOWER', 'UPPER', 'UNICODE',
        'SQLITE_VERSION', 'TO_CHAR', 'XMLTYPE', 'REGEXP_SUBSTR', 'NAME_CONST', 'POLYGON', 'MULTIPOINT', 'ROW',
    ];

    private const STATEMENTS = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER', 'TRUNCATE', 'EXEC', 'EXECUTE', 'DECLARE', 'SHUTDOWN', 'GRANT', 'REVOKE', 'COPY', 'LOAD', 'ATTACH', 'PRAGMA'];

    private const CATALOGS = '/^(?:INFORMATION_SCHEMA|MYSQL\.(?:USER|DB)|PG_CATALOG|PG_SHADOW|PG_USER|PG_TABLES|SQLITE_MASTER|SQLITE_SCHEMA|SYSOBJECTS|SYSCOLUMNS|SYS\.(?:OBJECTS|TABLES|COLUMNS|DATABASES|USER\$)|MASTER\.\.SYSDATABASES|ALL_TABLES|ALL_TAB_COLUMNS|USER_TABLES|DBA_USERS|MSYSOBJECTS|MSYSACCESSOBJECTS)/';

    public function inspect(Input $input, string $value): array
    {
        if (strlen($value) < 2 || !preg_match(self::GATE, $value)) {
            return [];
        }

        $best = null;
        $consider = static function (?array $hit) use (&$best): void {
            if ($hit !== null && ($best === null || $hit[1] > $best[1])) {
                $best = $hit;
            }
        };

        // Numeric probe: "42'" — scanners append a quote to provoke a database error.
        if (preg_match('/^\s*-?\d+\s*[\'"`)]{1,3}\s*$/D', $value)) {
            $consider(['sqli.probe', 25.0, 'Quote appended to a numeric value (error-based probing)']);
        }

        // Raw / numeric context
        $raw = L::tokenize($value);
        $consider(self::global($raw));
        $numStart = self::numericStart($raw);
        if ($numStart !== null) {
            $consider(self::breakout(array_slice($raw, $numStart), 'numeric'));
        }

        // Quoted contexts
        foreach (["'" => 'single', '"' => 'double'] as $quote => $ctx) {
            foreach (L::breakoutOffsets($value, $quote) as $offset) {
                $tail = substr($value, $offset);
                if (trim($tail) === '') {
                    continue;
                }
                $tokens = L::tokenize($tail);
                $consider(self::global($tokens));
                $consider(self::breakout($tokens, $ctx));
            }
        }

        // Inline comments used as separators inside keywords: UN/**/ION SEL/**/ECT
        if (str_contains($value, '/*') && $best === null) {
            $joined = preg_replace('#/\*(?!!).*?\*/#s', '', $value) ?? $value;
            if ($joined !== $value) {
                $consider(self::global(L::tokenize($joined)));
            }
        }

        if ($best === null) {
            return [];
        }
        $pos = (int) (stripos($value, 'union') ?: strcspn($value, '\'"();#-'));

        return [new Signal($best[0], 'sqli', $best[1], $best[2], $input->location(), Signal::excerpt($value, $pos))];
    }

    /**
     * Index of the first token after a leading numeric literal (and closing parentheses), or null.
     *
     * @param list<array{0: string, 1: string, 2?: bool}> $t
     */
    private static function numericStart(array $t): ?int
    {
        $i = 0;
        if (($t[0][0] ?? '') === L::OPERATOR && $t[0][1] === '-') {
            $i = 1;
        }
        if (($t[$i][0] ?? '') !== L::NUMBER) {
            return null;
        }
        $i++;

        return isset($t[$i]) ? $i : null;
    }

    /**
     * Patterns that are injection regardless of the surrounding context.
     *
     * @param list<array{0: string, 1: string, 2?: bool}> $all
     * @return array{0: string, 1: float, 2: string}|null
     */
    private static function global(array $all): ?array
    {
        $t = self::significant($all);
        $n = count($t);
        $best = null;
        $hasFrom = false;
        $catalog = false;
        for ($i = 0; $i < $n; $i++) {
            [$type, $v] = $t[$i];
            if ($type === L::KEYWORD && $v === 'FROM') {
                $hasFrom = true;
            }
            if ($type === L::KEYWORD && $v === 'UNION') {
                $j = $i + 1;
                while (isset($t[$j]) && ($t[$j][1] === 'ALL' || $t[$j][1] === 'DISTINCT' || $t[$j][0] === L::LPAREN)) {
                    $j++;
                }
                if (($t[$j][1] ?? '') === 'SELECT' && self::selectContinues($t, $j + 1)) {
                    return ['sqli.union', 100.0, 'UNION SELECT appends attacker-controlled query results'];
                }
            }
            if ($type === L::FUNC) {
                $arg = $t[$i + 2] ?? null; // $t[$i+1] is "("
                if (in_array($v, ['SLEEP', 'PG_SLEEP', 'DBMS_LOCK.SLEEP'], true) && $arg !== null
                    && (($arg[0] === L::NUMBER && ($t[$i + 3][0] ?? '') === L::RPAREN) || $arg[0] === L::LPAREN || $arg[0] === L::KEYWORD || $arg[0] === L::FUNC)) {
                    return ['sqli.time_based', 100.0, 'Time-delay function used for blind SQL injection'];
                }
                if ($v === 'BENCHMARK' && $arg !== null && $arg[0] === L::NUMBER && ($t[$i + 3][0] ?? '') === L::COMMA) {
                    return ['sqli.time_based', 100.0, 'BENCHMARK() used for blind SQL injection'];
                }
                if ($v === 'DBMS_PIPE.RECEIVE_MESSAGE' || $v === 'XP_CMDSHELL' || $v === 'MASTER..XP_CMDSHELL') {
                    return ['sqli.dangerous_function', 100.0, "Database function {$v}() used for timing or command execution"];
                }
                if (in_array($v, ['LOAD_FILE', 'UTL_HTTP.REQUEST', 'UTL_INADDR.GET_HOST_ADDRESS', 'SYS_EVAL', 'SYS_EXEC'], true)) {
                    $best = self::max($best, ['sqli.dangerous_function', 90.0, "Database function {$v}() reads files or reaches the network"]);
                }
                if (($v === 'EXTRACTVALUE' || $v === 'UPDATEXML') && self::containsAny($t, $i, 12, ['CONCAT', 'SELECT', '0X7E', 'VERSION', 'USER', 'DATABASE', '@@VERSION'])) {
                    $best = self::max($best, ['sqli.error_based', 90.0, "{$v}() used to leak data through database errors"]);
                }
            }
            if ($type === L::KEYWORD && $v === 'WAITFOR' && in_array($t[$i + 1][1] ?? '', ['DELAY', 'TIME'], true)) {
                return ['sqli.time_based', 100.0, 'WAITFOR DELAY used for blind SQL injection'];
            }
            if ($type === L::KEYWORD && $v === 'INTO' && in_array($t[$i + 1][1] ?? '', ['OUTFILE', 'DUMPFILE'], true)) {
                return ['sqli.file_write', 100.0, 'INTO OUTFILE/DUMPFILE writes query results to the server filesystem'];
            }
            if (($type === L::IDENT || $type === L::FUNC) && ($v === 'XP_CMDSHELL' || str_ends_with($v, '.XP_CMDSHELL'))) {
                return ['sqli.dangerous_function', 100.0, 'xp_cmdshell executes operating system commands'];
            }
            if ($type === L::IDENT && preg_match(self::CATALOGS, $v)) {
                $catalog = true;
            }
        }
        if ($catalog) {
            $best = self::max($best, $hasFrom
                ? ['sqli.catalog', 90.0, 'Query against database system catalog (schema enumeration)']
                : ['sqli.catalog_reference', 40.0, 'Reference to a database system catalog']);
        }
        if ($best === null) {
            $best = self::statement($t);
        }

        return $best;
    }

    /**
     * Analyze tokens that follow a breakout point.
     *
     * @param list<array{0: string, 1: string, 2?: bool}> $all
     * @return array{0: string, 1: float, 2: string}|null
     */
    private static function breakout(array $all, string $ctx): ?array
    {
        if ($all === []) {
            return null;
        }
        $quoted = $ctx !== 'numeric';

        // Immediate comment: admin'--  admin'#  admin'/*
        if ($quoted && $all[0][0] === L::COMMENT) {
            return ['sqli.comment_truncation', $ctx === 'single' ? 75.0 : 50.0, 'String terminated and the rest of the query commented out'];
        }
        if ($quoted && $all[0][0] === L::SEMICOLON && (count($all) === 1 || $all[1][0] === L::COMMENT)) {
            return ['sqli.comment_truncation', 60.0, 'String terminated and the statement ended early'];
        }

        $t = self::significant($all);
        $i = 0;
        while (($t[$i][0] ?? '') === L::RPAREN) {
            $i++;
        }
        if (!isset($t[$i])) {
            return null;
        }
        [$type, $v] = $t[$i];

        // Stacked queries: '; DROP TABLE users--
        if ($type === L::SEMICOLON && self::isStatement($t, $i + 1)) {
            return ['sqli.stacked', 100.0, 'A second SQL statement is appended to the query'];
        }

        // ORDER BY / GROUP BY column probing
        if ($type === L::KEYWORD && ($v === 'ORDER' || $v === 'GROUP') && ($t[$i + 1][1] ?? '') === 'BY') {
            $col = $t[$i + 2][0] ?? '';
            if ($col === L::NUMBER || $col === L::FUNC || $col === L::LPAREN) {
                return ['sqli.column_probe', 85.0, 'ORDER/GROUP BY appended to enumerate result columns'];
            }
            $after = $t[$i + 3] ?? null;
            if ($quoted && $col === L::IDENT && ($after === null || in_array($after[1], ['ASC', 'DESC'], true)) && end($all)[0] === L::COMMENT) {
                return ['sqli.column_probe', 50.0, 'ORDER/GROUP BY appended after a string terminator'];
            }
        }
        if ($type === L::KEYWORD && $v === 'HAVING' && isset($t[$i + 1]) && in_array($t[$i + 1][0], [L::NUMBER, L::STRING, L::FUNC], true)) {
            return ['sqli.column_probe', 80.0, 'HAVING clause appended to the query'];
        }
        if ($type === L::KEYWORD && $v === 'PROCEDURE' && ($t[$i + 1][1] ?? '') === 'ANALYSE') {
            return ['sqli.column_probe', 90.0, 'PROCEDURE ANALYSE appended to the query'];
        }

        // Arithmetic / concatenation into a function or subquery: '||(SELECT ..)||'   1*(SELECT ..)
        if (($type === L::OPERATOR || ($type === L::LOGIC && $v === '||')) && isset($t[$i + 1])) {
            $next = $t[$i + 1];
            if ($next[0] === L::LPAREN && ($t[$i + 2][1] ?? '') === 'SELECT') {
                return ['sqli.subquery', 90.0, 'Subquery injected through an operator'];
            }
            if ($next[0] === L::FUNC && ($quoted || in_array($next[1], self::SUSPICIOUS_FUNCS, true))) {
                return ['sqli.function_injection', $quoted ? 80.0 : 70.0, "Function {$next[1]}() injected through an operator"];
            }
        }

        if ($type !== L::LOGIC) {
            // '... WHERE 1=1   ' LIMIT 1--   (but not the prose "Where were you?")
            $a = $t[$i + 1] ?? null;
            $b = $t[$i + 2] ?? null;
            if ($quoted && $type === L::KEYWORD && (
                ($v === 'WHERE' && $a !== null && $b !== null && in_array($a[0], [L::NUMBER, L::STRING, L::IDENT], true) && $b[0] === L::OPERATOR && in_array($b[1], self::COMPARISON, true))
                || ($v === 'LIMIT' && $a !== null && $a[0] === L::NUMBER)
            )) {
                return ['sqli.clause_injection', 60.0, "{$v} clause injected after a string terminator"];
            }

            return null;
        }

        // Logic-led expressions: ' OR 1=1--   1 AND 2>1   ' or 'x'='x   ') or ('a'='a
        $j = $i + 1;
        $parens = 0;
        while (($t[$j][0] ?? '') === L::LPAREN) {
            $j++;
            $parens++;
        }
        $e = $t[$j] ?? null;
        if ($e === null) {
            return $quoted ? ['sqli.logic', 30.0, 'Boolean operator appended after a string terminator'] : null;
        }
        if ($e[0] === L::KEYWORD && in_array($e[1], ['SELECT', 'EXISTS', 'CASE'], true)) {
            return ['sqli.subquery', 95.0, 'Boolean condition built from an injected subquery'];
        }
        if ($e[0] === L::OPERATOR && $e[1] === 'NOT' && isset($t[$j + 1])) {
            $e = $t[++$j];
        }
        if ($e[0] === L::FUNC) {
            if ($quoted || in_array($e[1], self::SUSPICIOUS_FUNCS, true)) {
                return ['sqli.blind_function', 90.0, "Boolean condition built from {$e[1]}() (blind injection)"];
            }

            return ['sqli.logic', 40.0, 'Boolean condition with a function call appended to a numeric value'];
        }

        $op = $t[$j + 1] ?? null;
        $rhs = $t[$j + 2] ?? null;
        $isLiteral = static fn (?array $x): bool => $x !== null && (in_array($x[0], [L::NUMBER, L::STRING, L::VARIABLE], true) || in_array($x[1], ['TRUE', 'FALSE', 'NULL'], true) && $x[0] === L::KEYWORD);
        $isOperand = static fn (?array $x): bool => $x !== null && ($isLiteral($x) || in_array($x[0], [L::IDENT, L::FUNC, L::LPAREN], true));

        if ($op !== null && in_array($op[1], self::COMPARISON, true) && ($op[0] === L::OPERATOR) && $isOperand($e)) {
            $rhs2 = $rhs;
            if ($op[1] === 'IS' && $rhs !== null && $rhs[1] === 'NOT') {
                $rhs2 = $t[$j + 3] ?? $rhs; // IS NOT NULL
            }
            if ($isOperand($rhs2) || ($rhs2 !== null && $rhs2[0] === L::KEYWORD)) {
                if ($quoted) {
                    return ['sqli.tautology', 100.0, 'Injected boolean comparison changes the query logic (e.g. OR 1=1)'];
                }
                if ($isLiteral($e) && ($isLiteral($rhs2) || ($rhs2 !== null && $rhs2[0] === L::KEYWORD))) {
                    return ['sqli.tautology', 90.0, 'Constant comparison appended to a numeric value (e.g. 1 AND 1=1)'];
                }
                if ($rhs2 !== null && ($rhs2[0] === L::FUNC || $rhs2[0] === L::LPAREN)) {
                    return ['sqli.tautology', 85.0, 'Comparison against a function or subquery appended to a numeric value'];
                }

                return ['sqli.logic', 40.0, 'Comparison appended to a numeric value'];
            }
        }

        // ' or 1--   ' or 'x   ' or true#
        if ($isLiteral($e) && ($op === null || in_array($op[0], [L::RPAREN, L::SEMICOLON], true) || self::commentFollows($all, $e))) {
            return $quoted
                ? ['sqli.tautology', 85.0, 'Always-true boolean literal appended after a string terminator']
                : ['sqli.logic', 25.0, 'Boolean literal appended to a numeric value'];
        }

        if ($parens > 0 && $quoted) {
            return ['sqli.logic', 60.0, 'Parenthesised boolean expression injected after a string terminator'];
        }

        // "Jones' and Smith's houses": a possessive followed by prose is not evidence.
        return null;
    }

    /**
     * Low-weight evidence: complete SQL statements submitted as data (legitimate on developer
     * forums, so this never blocks on its own).
     *
     * @param list<array{0: string, 1: string, 2?: bool}> $t
     * @return array{0: string, 1: float, 2: string}|null
     */
    private static function statement(array $t): ?array
    {
        $n = count($t);
        for ($i = 0; $i < $n; $i++) {
            if ($t[$i][0] !== L::KEYWORD) {
                continue;
            }
            $v = $t[$i][1];
            $a = $t[$i + 1] ?? [null, null];
            $b = $t[$i + 2] ?? [null, null];
            if (($v === 'DROP' && in_array($a[1], ['TABLE', 'DATABASE', 'SCHEMA'], true))
                || ($v === 'DELETE' && $a[1] === 'FROM')
                || ($v === 'INSERT' && $a[1] === 'INTO')
                || ($v === 'TRUNCATE' && $a[1] === 'TABLE')
                || ($v === 'UPDATE' && $a[0] === L::IDENT && $b[1] === 'SET')) {
                return ['sqli.statement', 40.0, 'Data-modifying SQL statement submitted as input'];
            }
            if ($v === 'SELECT' && self::selectContinues($t, $i + 1)) {
                for ($j = $i + 1; $j < min($n, $i + 12); $j++) {
                    if ($t[$j][1] === 'FROM' && $t[$j][0] === L::KEYWORD && isset($t[$j + 1]) && in_array($t[$j + 1][0], [L::IDENT, L::LPAREN], true)) {
                        return ['sqli.statement', 30.0, 'SQL SELECT statement submitted as input'];
                    }
                }
            }
        }

        return null;
    }

    /** @param list<array{0: string, 1: string, 2?: bool}> $t */
    private static function selectContinues(array $t, int $j): bool
    {
        $x = $t[$j] ?? null;
        if ($x === null || ($x[0] === L::KEYWORD && $x[1] === 'FROM')) {
            return false; // "select from listings" is English, not SQL
        }
        if (in_array($x[0], [L::NUMBER, L::STRING, L::VARIABLE, L::FUNC, L::LPAREN, L::KEYWORD], true)) {
            return true;
        }
        if ($x[0] === L::OPERATOR && $x[1] === '*') {
            return true;
        }
        if ($x[0] === L::IDENT) {
            $after = $t[$j + 1] ?? null;

            return $after === null || $after[0] === L::COMMA || $after[1] === 'FROM' || $after[0] === L::OPERATOR;
        }

        return false;
    }

    /** @param list<array{0: string, 1: string, 2?: bool}> $t */
    private static function isStatement(array $t, int $i): bool
    {
        $v = $t[$i] ?? null;
        if ($v === null || $v[0] !== L::KEYWORD || !in_array($v[1], self::STATEMENTS, true)) {
            return false;
        }
        $a = $t[$i + 1] ?? [null, null];
        $b = $t[$i + 2] ?? [null, null];

        return match ($v[1]) {
            'SELECT' => self::selectContinues($t, $i + 1),
            'DROP', 'CREATE', 'ALTER', 'TRUNCATE' => in_array($a[1], ['TABLE', 'DATABASE', 'SCHEMA', 'USER', 'PROCEDURE', 'FUNCTION', 'TRIGGER', 'VIEW', 'INDEX', 'LOGIN'], true),
            'DELETE' => $a[1] === 'FROM' || $a[0] === L::IDENT,
            'INSERT' => $a[1] === 'INTO',
            'UPDATE' => $a[0] === L::IDENT && $b[1] === 'SET',
            'EXEC', 'EXECUTE' => in_array($a[0], [L::IDENT, L::FUNC, L::LPAREN, L::VARIABLE], true),
            'DECLARE' => $a[0] === L::VARIABLE,
            'SHUTDOWN' => true,
            'GRANT', 'REVOKE' => $a[0] === L::KEYWORD || $a[0] === L::IDENT,
            'COPY' => $a[0] === L::IDENT || $a[0] === L::LPAREN,
            'LOAD' => in_array($a[1], ['DATA', 'XML'], true),
            'ATTACH' => $a[1] === 'DATABASE' || $a[0] === L::STRING,
            // PRAGMA, the last statement keyword this method is called for.
            default => $a[0] === L::IDENT || $a[0] === L::FUNC,
        };
    }

    /**
     * @param list<array{0: string, 1: string, 2?: bool}> $tokens
     * @return list<array{0: string, 1: string, 2?: bool}>
     */
    private static function significant(array $tokens): array
    {
        $out = [];
        foreach ($tokens as $tok) {
            if ($tok[0] !== L::COMMENT) {
                $out[] = $tok;
            }
        }

        return $out;
    }

    /**
     * @param list<array{0: string, 1: string, 2?: bool}> $all
     * @param array{0: string, 1: string, 2?: bool} $token
     */
    private static function commentFollows(array $all, array $token): bool
    {
        $idx = array_search($token, $all, true);

        return $idx !== false && ($all[$idx + 1][0] ?? '') === L::COMMENT;
    }

    /**
     * @param list<array{0: string, 1: string, 2?: bool}> $t
     * @param list<string> $needles
     */
    private static function containsAny(array $t, int $from, int $span, array $needles): bool
    {
        for ($k = $from; $k < min(count($t), $from + $span); $k++) {
            if (in_array($t[$k][1], $needles, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array{0: string, 1: float, 2: string}|null $a
     * @param array{0: string, 1: float, 2: string} $b
     * @return array{0: string, 1: float, 2: string}
     */
    private static function max(?array $a, array $b): array
    {
        return ($a === null || $b[1] > $a[1]) ? $b : $a;
    }
}
