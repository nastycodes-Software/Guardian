<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * Path traversal, local/remote file inclusion and PHP stream-wrapper abuse.
 */
final class TraversalDetector implements InputDetector
{
    private const SENSITIVE = '#(?:^|[/\\\\])(?:etc[/\\\\](?:passwd|shadow|group|hosts|issue|crontab|sudoers|mysql/my\.cnf|nginx/nginx\.conf|apache2?/apache2?\.conf|httpd/conf/httpd\.conf)'
        . '|proc[/\\\\](?:self|\d+)[/\\\\](?:environ|cmdline|fd|maps|status|cwd|root|exe)'
        . '|windows[/\\\\](?:win\.ini|system\.ini|system32[/\\\\])|boot\.ini|winnt[/\\\\]'
        . '|(?:inetpub|xampp|wamp)[/\\\\]|web\.config\b|wp-config\.php|configuration\.php|LocalSettings\.php|\.env\b|\.htaccess|\.htpasswd'
        . '|\.git[/\\\\](?:config|HEAD)|\.ssh[/\\\\]|id_rsa|id_ed25519|authorized_keys|\.bash_history|\.aws[/\\\\]credentials'
        . '|var[/\\\\]log[/\\\\]|usr[/\\\\]local[/\\\\]etc[/\\\\]|php\.ini\b)#i';

    public function inspect(Input $input, string $value): array
    {
        if (strlen($value) < 3) {
            return [];
        }
        $out = [];

        // PHP stream wrappers: php://filter/convert.base64-encode/resource=index.php
        if (str_contains($value, ':') && preg_match('#\b(php|phar|zip|expect|glob|compress\.zlib|compress\.bzip2|data|ogg|rar|ssh2(?:\.\w+)?)://#i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $scheme = strtolower($m[1][0]);
            $score = match ($scheme) {
                'php', 'phar', 'expect' => 95.0,
                'data' => preg_match('#data://(?:text/plain|application/x-httpd-php)?;?base64,|data://text/plain,\s*<\?#i', $value) ? 90.0 : 50.0,
                default => 75.0,
            };
            $out[] = new Signal('traversal.stream_wrapper', 'traversal', $score, "PHP stream wrapper {$scheme}:// used for file inclusion", $input->location(), Signal::excerpt($value, (int) $m[0][1]));
        }
        if (stripos($value, 'file://') !== false && preg_match('#file://+(?:localhost)?/?(?:[a-z]:)?[/\\\\]#i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $out[] = new Signal('traversal.file_url', 'traversal', 70.0, 'file:// URL referencing the server filesystem', $input->location(), Signal::excerpt($value, (int) $m[0][1]));
        }

        // Directory traversal sequences, including Windows separators and "....//" filter bypasses
        $hasDots = str_contains($value, '..');
        $count = $hasDots ? preg_match_all('#(?:^|[/\\\\;])\.{2,}(?:[/\\\\]|;)|[/\\\\]\.{2,}$#', $value) : 0;
        $sensitive = preg_match(self::SENSITIVE, $value, $sm, PREG_OFFSET_CAPTURE) === 1;

        if ($count > 0) {
            $score = match (true) {
                $sensitive => 100.0,
                $count >= 3 => 75.0,
                $count === 2 => 50.0,
                default => $input->source === Input::PATH ? 40.0 : 10.0, // "../images/logo.png" is common
            };
            $msg = $sensitive ? 'Directory traversal to a sensitive system file' : "Directory traversal sequence ({$count}x ../)";
            $out[] = new Signal('traversal.dotdot', 'traversal', $score, $msg, $input->location(), Signal::excerpt($value, (int) strpos($value, '..')));
        } elseif ($sensitive && $input->source !== Input::PATH) {
            // Absolute path to a sensitive file supplied as a parameter (LFI without ../)
            $abs = preg_match('#^\s*(?:file:/+)?(?:[a-z]:)?[/\\\\]#i', $value) === 1;
            // A value that *is* an absolute path is LFI; a mention inside prose is barely evidence.
            $out[] = new Signal('traversal.sensitive_file', 'traversal', $abs ? 85.0 : 10.0, 'Reference to a sensitive system file', $input->location(), Signal::excerpt($value, (int) $sm[0][1]));
        }

        // Remote file inclusion: a URL ending in "?" or "%00" makes the application's suffix inert.
        if (preg_match('#^\s*(?:https?|ftps?)://[^\s]+\.(?:txt|php|jpg|gif|png)\?+$|^\s*(?:https?|ftps?)://\S+\?$#i', $value)) {
            $out[] = new Signal('traversal.remote_include', 'traversal', 60.0, 'Remote file inclusion pattern (URL terminated by "?")', $input->location(), Signal::excerpt($value));
        }

        // NUL byte truncation (PHP already decoded %00 for us)
        if (str_contains($input->value, "\0") && $input->source !== Input::FILE) {
            $out[] = new Signal('traversal.null_byte', 'traversal', 60.0, 'NUL byte used to truncate a path or string', $input->location(), Signal::excerpt($input->value, (int) strpos($input->value, "\0")));
        }

        return $out;
    }
}
