<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * Operating system command injection: shell metacharacters chained with commands,
 * command substitution, IFS/brace-expansion evasions, reverse shells and Shellshock.
 */
final class CommandInjectionDetector implements InputDetector
{
    private const COMMANDS = 'id|whoami|uname|cat|tac|nl|head|tail|more|less|ls|dir|pwd|wget|curl|fetch|nc|ncat|netcat|socat|telnet|bash|sh|zsh|ksh|dash|csh|tcsh|python[23]?|perl|ruby|php|node|lua|ping|nslookup|dig|host|sleep|echo|printf|printenv|env|set|ifconfig|ipconfig|ip|netstat|ss|ps|kill|pkill|net|powershell|pwsh|cmd|certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|chmod|chown|rm|cp|mv|touch|mkfifo|base64|xxd|od|hostname|systeminfo|type|find|awk|sed|grep|tar|crontab|sudo|su|useradd|passwd|whoami\.exe|curl\.exe|nohup|timeout|eval|exec|busybox|openssl|ssh|scp|ftp|tftp|java|jrunscript';

    /** Commands that are also everyday English words. */
    private const AMBIGUOUS = ['more', 'less', 'set', 'type', 'find', 'host', 'net', 'env', 'ip', 'ss', 'dir', 'head', 'tail', 'cat', 'echo', 'sleep', 'kill', 'touch', 'nl', 'tac', 'od', 'su', 'rm', 'cp', 'mv', 'sh', 'timeout', 'exec', 'eval', 'fetch', 'java', 'node', 'printf', 'ping', 'dig', 'ps', 'id', 'grep', 'sed', 'awk', 'tar', 'ftp', 'php', 'ruby', 'lua', 'nohup'];

    public function inspect(Input $input, string $value): array
    {
        if (strlen($value) < 2 || strpbrk($value, ";|&`$\n(){}<>") === false) {
            return [];
        }
        $best = null;
        $consider = static function (string $id, float $score, string $msg, int $pos) use (&$best): void {
            if ($best === null || $score > $best[1]) {
                $best = [$id, $score, $msg, $pos];
            }
        };

        // Shellshock: () { :; };
        if (preg_match('/\(\s*\)\s*\{[^}]*;\s*\}\s*;/', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('command.shellshock', 100.0, 'Shellshock (CVE-2014-6271) function definition', (int) $m[0][1]);
        }

        // Reverse shells and droppers
        if (preg_match('#/dev/(?:tcp|udp)/[\w.\-]+/\d+|\b(?:bash|sh)\s+-i\s*[>&]|\bnc(?:at)?\b[^\n|;]*\s-[a-z]*e\s|\bmkfifo\s+/tmp/|\b(?:curl|wget)\b[^\n|;]+\|\s*(?:ba|z|k)?sh\b|\bpowershell(?:\.exe)?\s+(?:-\w+\s+)*-(?:e|enc|encodedcommand|c|command)\b|\bIEX\s*\(\s*New-Object#i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('command.reverse_shell', 100.0, 'Reverse shell or remote payload execution', (int) $m[0][1]);
        }

        // Command substitution: $(id)  `id`
        if (preg_match('/\$\(\s*(?:' . self::COMMANDS . ')\b/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('command.substitution', 90.0, 'Shell command substitution', (int) $m[0][1]);
        }
        // Backticks double as Markdown code spans ("use `ls -la` to list files"). Treat them as
        // substitution only where shell syntax surrounds them: value start, =, ;, |, &, (, quotes.
        if (str_contains($value, '`') && preg_match('/(^|[=;|&(\'"]\s*|.)`\s*(?:' . self::COMMANDS . ')\b[^`]*`/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $shellContext = $m[1][0] === '' || trim($m[1][0]) !== '' && !ctype_alnum(trim($m[1][0])) && !in_array(trim($m[1][0]), ['.', ',', ':', '!', '?'], true);
            $consider('command.substitution', $shellContext ? 90.0 : 25.0, $shellContext ? 'Shell command substitution' : 'Backtick-quoted command (likely a code span)', (int) $m[0][1]);
        }

        // Evasions: ${IFS}, $IFS$9, {cat,/etc/passwd}, c'a't, \c\a\t
        if (preg_match('/\$\{?IFS\}?|\{(?:' . self::COMMANDS . '),[^}]*\}|;\s*\w*[\'"]\w[\'"]\w+\s+\/|\$\{(?:PATH|HOME|SHELL):\d+:\d+\}/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('command.evasion', 90.0, 'Shell parsing trick used to evade filters', (int) $m[0][1]);
        }

        // Classic blind probes glued to a value: 127.0.0.1;id   x|whoami   foo&&uname -a
        // A leading/embedded newline acts as a separator too, except in free-text body fields.
        $textField = $input->source === Input::BODY || $input->source === Input::RAW;
        // A value that *starts* with a separator ("| id", "; uname -a") is chaining by construction.
        $glue = $textField ? '(?:[^\s;|&]|^\s*)(?:;|\|\|?|&&?)' : '(?:(?:[^\s;|&]|^\s*)(?:;|\|\|?|&&?)|(?:^|[^\n])\n)';
        if (preg_match('/' . $glue . '\s*(?:id|whoami|uname(?:\s+-a)?|ls(?:\s+-la?)?|pwd|ifconfig|ipconfig|hostname|ps|sleep\s+\d+|ping\s+-[cn]\s*\d+\s+\S+)\s*(?:[;|#`\'"&]|$)/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('command.chaining', 85.0, 'Command appended to a value with a shell separator', (int) $m[0][1]);
        }

        // Metacharacter + command
        if (preg_match_all('/(?:^|[;&|\n]|\|\||&&)\s*(?:[\'"]\s*)?(?:\/(?:usr\/)?(?:local\/)?s?bin\/)?(' . self::COMMANDS . ')(?=$|[\s;|&<>\'"`#)])(.{0,40})/im', $value, $all, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($all as $m) {
                $rawSep = substr($m[0][0], 0, (int) ($m[1][1] - $m[0][1]));
                $newline = str_contains($rawSep, "\n");
                $sep = trim($rawSep);
                $lineStart = $sep === '';
                if ($lineStart && ((!$newline && $m[0][1] === 0) || $textField)) {
                    // A value or text-area line that merely starts with "cat ..." / "ls -l" is not chaining.
                    continue;
                }
                $cmd = strtolower($m[1][0]);
                $rest = $m[2][0];
                // Strong: followed by end, another metachar, a flag, a path, a variable or a redirect
                // English words ("more", "type", "set", ...) need unmistakable shell arguments.
                $ambiguous = in_array($cmd, self::AMBIGUOUS, true);
                $strong = preg_match($ambiguous
                    ? '#^\s+(?:-{1,2}[a-z]\w*(?:\s|$)|/(?:etc|tmp|bin|usr|var|dev|proc|home|root)\b|~/|\$\w|[a-z]:\\\\|[\w.-]+\.(?:sh|php|py|pl|exe|ps1)\b)#i'
                    : '#^\s*(?:$|[;|&<>`\#]|-{1,2}[a-z]|/|~|\$|\\\\|[a-z]:\\\\|\d+\.\d+\.\d+\.\d+|[\w.-]+\.(?:sh|php|txt|py|pl|exe|ps1)\b|https?://|[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\s*(?:$|[;|&`]))#i', $rest) === 1;
                if ($ambiguous && !$strong) {
                    continue;
                }
                if ($lineStart && !$strong) {
                    continue;
                }
                if ($strong) {
                    $consider('command.chaining', 85.0, "Shell metacharacter followed by command '{$cmd}'", (int) $m[0][1]);
                } elseif (in_array($sep, [';', '|', '||', '&&'], true)) {
                    $consider('command.chaining', 35.0, "Shell metacharacter followed by command-like word '{$cmd}'", (int) $m[0][1]);
                }
            }
        }

        if ($best === null) {
            return [];
        }

        return [new Signal($best[0], 'command', $best[1], $best[2], $input->location(), Signal::excerpt($value, $best[3]))];
    }
}
