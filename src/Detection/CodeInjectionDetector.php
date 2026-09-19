<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * Server-side code injection families: PHP code and object injection, template injection
 * (Twig, Smarty, Blade, Jinja-style probes), Log4Shell/JNDI lookups, Java expression
 * languages (OGNL/SpEL), XML external entities, and out-of-band interaction domains used by
 * vulnerability scanners to confirm blind bugs.
 *
 * Several of these target other platforms (Java). They are still reported: a client spraying
 * them is demonstrably hostile, which feeds Guardian's behavioural correlation.
 */
final class CodeInjectionDetector implements InputDetector
{
    private const PHP_EXEC = 'eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function|phpinfo|call_user_func(?:_array)?|preg_replace|array_map|usort|register_shutdown_function|include|include_once|require|require_once|file_put_contents|fputs|fwrite|move_uploaded_file';
    private const PHP_OBFUSCATION = 'base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode|chr|urldecode|rawurldecode';

    private const OAST = '/\b[a-z0-9-]+\.(?:burpcollaborator\.net|oastify\.com|interact\.sh|interactsh\.com|oast\.(?:pro|live|site|online|fun|me)|dnslog\.cn|ceye\.io|requestbin\.(?:net|com)|canarytokens\.com|bxss\.me|xss\.ht|pipedream\.net|webhook\.site)\b/i';

    public function inspect(Input $input, string $value): array
    {
        if (strlen($value) < 4) {
            return [];
        }
        $out = [];
        $add = static function (string $id, string $category, float $score, string $msg, int $pos) use (&$out, $input, $value): void {
            $out[] = new Signal($id, $category, $score, $msg, $input->location(), Signal::excerpt($value, $pos));
        };
        $hasParen = str_contains($value, '(');

        // --- PHP ---------------------------------------------------------------------------
        if (str_contains($value, '<?') && preg_match('/<\?(?:php\b|=)/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $add('code.php_tag', 'code', str_starts_with(strtolower($m[0][0]), '<?php') ? 90.0 : 70.0, 'PHP open tag in input', (int) $m[0][1]);
        }
        if ($hasParen && preg_match('/\b(' . self::PHP_EXEC . ')\s*\(\s*(?:' . self::PHP_OBFUSCATION . ')\s*\(/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $add('code.php_obfuscated_exec', 'code', 100.0, "Obfuscated PHP execution {$m[1][0]}(" . '…(', (int) $m[0][1]);
        } elseif ($hasParen && preg_match('/(?:^|[;{}\s(\'"`?>])(eval|assert|system|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function|phpinfo)\s*\(\s*(?:\$|[\'"`]|\)|\w+\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|SERVER))/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $add('code.php_exec', 'code', 80.0, "Call to PHP code/command execution function {$m[1][0]}()", (int) $m[1][1]);
        }
        if (preg_match('/\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[/', $value, $m, PREG_OFFSET_CAPTURE) && preg_match('/[;(]/', $value)) {
            $add('code.php_superglobal', 'code', 60.0, 'PHP superglobal access in input (web shell pattern)', (int) $m[0][1]);
        }
        // PHP object injection: O:8:"stdClass":1:{...}  C:11:"ArrayObject":...
        if (str_contains($value, ':{') && preg_match('/(?:^|[;{(\s])[OC]:\+?\d+:"[A-Za-z_\\\\\x80-\xff][\w\\\\\x80-\xff]*":\d+:\{/', $value, $m, PREG_OFFSET_CAPTURE)) {
            $add('code.php_object_injection', 'code', 90.0, 'Serialized PHP object (object injection / POP chain)', (int) $m[0][1]);
        }
        // Phar deserialization trigger
        if (stripos($value, '__HALT_COMPILER') !== false) {
            $add('code.phar', 'code', 85.0, 'PHAR stub in input', (int) stripos($value, '__HALT_COMPILER'));
        }

        // --- Template injection -------------------------------------------------------------
        if (str_contains($value, '{') || str_contains($value, '<%') || str_contains($value, '$')) {
            if (preg_match('/\{\{[^}]*(?:_self\b|\.env\b|registerUndefinedFilterCallback|getFilter|setCache|__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|lipsum|cycler|joiner|request\.application|config\.items|self\._TemplateReference|app\.request\.server)[^}]*\}\}/i', $value, $m, PREG_OFFSET_CAPTURE)) {
                $add('code.ssti', 'code', 95.0, 'Server-side template injection gadget', (int) $m[0][1]);
            } elseif (preg_match('/\|\s*(?:filter|map|reduce|sort)\s*\(\s*[\'"](?:system|exec|passthru|shell_exec|popen|proc_open)[\'"]/i', $value, $m, PREG_OFFSET_CAPTURE)) {
                $add('code.ssti', 'code', 100.0, 'Twig filter callback set to a command execution function', (int) $m[0][1]);
            } elseif (preg_match('/\{(?:php|system|exec|passthru|shell_exec|\$smarty\.(?:version|template_object))[^}]*\}|\{\s*Smarty_Internal_Write_File::/i', $value, $m, PREG_OFFSET_CAPTURE)) {
                $add('code.ssti', 'code', 80.0, 'Smarty template code injection', (int) $m[0][1]);
            } elseif (preg_match('/\{\{\s*\d{1,6}\s*[*+]\s*[\'"]?\d{1,6}[\'"]?\s*\}\}|\$\{\s*\d{1,6}\s*\*\s*\d{1,6}\s*\}|<%=?\s*\d{1,6}\s*\*\s*\d{1,6}\s*%>|#\{\s*\d{1,6}\s*\*\s*\d{1,6}\s*\}|\{\{=\s*\d+\s*\*\s*\d+\s*\}\}|@\(\s*\d+\s*\*\s*\d+\s*\)/', $value, $m, PREG_OFFSET_CAPTURE)) {
                $add('code.ssti_probe', 'code', 60.0, 'Template injection probe (arithmetic expression)', (int) $m[0][1]);
            }
            // Java expression languages (Struts OGNL, Spring SpEL)
            if (preg_match('/%\{\s*\(?#|\$\{\s*(?:T\s*\(\s*java\.|#_memberAccess|@java\.lang|new\s+java\.)|#\{\s*T\s*\(|\(#_memberAccess|java\.lang\.Runtime|ProcessBuilder\s*\(/i', $value, $m, PREG_OFFSET_CAPTURE)) {
                $add('code.expression_language', 'code', 90.0, 'Java expression-language injection (OGNL/SpEL)', (int) $m[0][1]);
            }
            // Log4Shell / JNDI lookups (with nested-lookup obfuscation removed)
            if (str_contains($value, '${')) {
                $jndi = self::unfoldLookups($value);
                if (preg_match('/\$\{\s*jndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nds|nis|http)?/i', $jndi, $m, PREG_OFFSET_CAPTURE)) {
                    $add('code.jndi', 'code', 100.0, 'JNDI lookup (Log4Shell, CVE-2021-44228)', (int) $m[0][1]);
                }
            }
        }

        // --- XML external entities ------------------------------------------------------------
        if (str_contains($value, '<!') && preg_match('/<!ENTITY\s+%?\s*[\w.-]+\s+(?:SYSTEM|PUBLIC)\b/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $add('xxe.external_entity', 'xxe', 100.0, 'XML external entity declaration (XXE)', (int) $m[0][1]);
        } elseif (str_contains($value, '<!') && preg_match_all('/<!ENTITY\s/i', $value) >= 3) {
            $add('xxe.entity_expansion', 'xxe', 80.0, 'Multiple XML entity declarations (entity expansion / billion laughs)', (int) stripos($value, '<!ENTITY'));
        }
        if (str_contains($value, '<xi:include') || preg_match('/xmlns:xi\s*=\s*["\']http:\/\/www\.w3\.org\/2001\/XInclude/i', $value)) {
            $add('xxe.xinclude', 'xxe', 85.0, 'XInclude directive in XML input', (int) stripos($value, 'xi'));
        }

        // --- Out-of-band interaction domains --------------------------------------------------
        if (str_contains($value, '.') && preg_match(self::OAST, $value, $m, PREG_OFFSET_CAPTURE)) {
            $add('scanner.oast_domain', 'scanner', 70.0, 'Out-of-band testing domain (blind vulnerability scanner)', (int) $m[0][1]);
        }

        return $out;
    }

    /** ${${lower:j}ndi:...}, ${${::-j}${::-n}di:...}, ${env:X:-j} → ${jndi:...} */
    private static function unfoldLookups(string $value): string
    {
        for ($i = 0; $i < 8; $i++) {
            $next = preg_replace(
                ['/\$\{(?:lower|upper)\s*:\s*([^${}]*)\}/i', '/\$\{[^${}:]*(?::[^${}:]*)*?:-([^${}]*)\}/', '/\$\{(?:date|main|sys|java|base64|bundle|ctx|docker|k8s|marker|spring|web|event|sd)\s*:\s*[\'"]?([^${}\'"]*)[\'"]?\}/i'],
                ['$1', '$1', '$1'],
                $value,
            ) ?? $value;
            if ($next === $value) {
                break;
            }
            $value = $next;
        }

        return $value;
    }
}
