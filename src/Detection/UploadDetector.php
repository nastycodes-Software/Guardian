<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Http\Request;

/**
 * File upload abuse: executable extensions, double extensions, server config overrides,
 * path tricks in filenames, and PHP code or PHAR stubs hidden inside uploaded content
 * (polyglot images).
 */
final class UploadDetector implements RequestDetector
{
    private const EXECUTABLE = 'php\d?|phtml|pht|phar|phps|pgif|shtml|inc|hphp|ctp|module|asp|aspx|ashx|asmx|cer|asa|jsp|jspx|jsw|jsv|jspf|cfm|cgi|pl|py|rb|sh|svg';

    public function inspectRequest(Request $request): array
    {
        $out = [];
        foreach ($request->files as $file) {
            $name = $file['name'];
            $loc = 'file:' . $file['field'];
            $lower = strtolower(rtrim($name, ". \t"));

            if (preg_match('#[/\\\\]|\.\.|\x00|[\r\n]#', $name)) {
                $out[] = new Signal('upload.path_in_name', 'upload', 90.0, 'Path or control characters in upload filename', $loc, Signal::excerpt($name));
            }
            if (in_array($lower, ['.htaccess', '.user.ini', 'web.config', 'php.ini', '.htpasswd'], true) || str_ends_with($lower, '/.htaccess')) {
                $out[] = new Signal('upload.config_override', 'upload', 100.0, "Upload of server configuration file {$name}", $loc, Signal::excerpt($name));
            } elseif (preg_match('/\.(' . self::EXECUTABLE . ')$/', $lower, $m)) {
                $score = $m[1] === 'svg' ? 0.0 : (str_starts_with($m[1], 'ph') || $m[1] === 'pgif' || $m[1] === 'inc' ? 100.0 : 70.0);
                if ($score > 0) {
                    $out[] = new Signal('upload.executable', 'upload', $score, "Upload of server-executable file type .{$m[1]}", $loc, Signal::excerpt($name));
                }
            } elseif (preg_match('/\.(php\d?|phtml|phar|pht|asp|aspx|jsp)\.[a-z0-9]{1,5}$/', $lower, $m)) {
                $out[] = new Signal('upload.double_extension', 'upload', 75.0, "Double extension .{$m[1]}.* (handler confusion)", $loc, Signal::excerpt($name));
            }

            // Content sniffing of the temporary file (first and last 8 KiB)
            $tmp = $file['tmp'];
            if ($tmp !== '' && is_file($tmp) && is_readable($tmp)) {
                $size = (int) filesize($tmp);
                $fh = fopen($tmp, 'rb');
                if ($fh !== false) {
                    $head = (string) fread($fh, 8192);
                    $tail = '';
                    if ($size > 8192) {
                        fseek($fh, max(8192, $size - 8192));
                        $tail = (string) fread($fh, 8192);
                    }
                    fclose($fh);
                    $sample = $head . $tail;
                    $isSvg = stripos($head, '<svg') !== false;
                    if (preg_match('/<\?php|<\?=|<script[^>]+language\s*=\s*["\']?php/i', $sample)) {
                        $out[] = new Signal('upload.php_content', 'upload', 95.0, 'Uploaded file contains PHP code', $loc, Signal::excerpt($name));
                    } elseif (stripos($sample, '__HALT_COMPILER') !== false) {
                        $out[] = new Signal('upload.phar_content', 'upload', 90.0, 'Uploaded file contains a PHAR stub', $loc, Signal::excerpt($name));
                    } elseif ($isSvg && preg_match('/<script\b|\bon[a-z]{4,}\s*=|javascript:/i', $sample)) {
                        $out[] = new Signal('upload.active_svg', 'upload', 70.0, 'Uploaded SVG contains script', $loc, Signal::excerpt($name));
                    }
                }
            }
        }

        return $out;
    }
}
