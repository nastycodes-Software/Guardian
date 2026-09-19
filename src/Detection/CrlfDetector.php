<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * HTTP response splitting / header injection via CR/LF in values that applications
 * commonly reflect into headers (redirect targets, cookie values, filenames).
 */
final class CrlfDetector implements InputDetector
{
    public function inspect(Input $input, string $value): array
    {
        // Text areas legitimately contain line breaks ("Location: Berlin" on its own line), so
        // body fields are excluded.
        if ($input->source === Input::BODY || $input->source === Input::RAW || $input->source === Input::FILE) {
            return [];
        }
        if (strpbrk($value, "\r\n") === false) {
            return [];
        }
        if (preg_match('/[\r\n]+\s*(?:set-cookie|location|content-(?:type|length|disposition|security-policy)|refresh|x-xss-protection|access-control-allow-\w+|http\/\d(?:\.\d)?|transfer-encoding|link|host)\s*:?/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            return [new Signal('crlf.header_injection', 'crlf', 85.0, 'CR/LF followed by an HTTP header (response splitting)', $input->location(), Signal::excerpt($value, (int) $m[0][1]))];
        }
        if (preg_match('/\r\n\r\n|\n\n\s*</', $value, $m, PREG_OFFSET_CAPTURE)) {
            return [new Signal('crlf.body_injection', 'crlf', 70.0, 'Blank line injected to start a forged response body', $input->location(), Signal::excerpt($value, (int) $m[0][1]))];
        }
        if ($input->source === Input::PATH || $input->source === Input::HEADER) {
            return [new Signal('crlf.line_break', 'crlf', 40.0, 'Line break in the request path or a header value', $input->location(), Signal::excerpt($value, (int) strcspn($value, "\r\n")))];
        }

        return [];
    }
}
