<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Config;
use Guardian\Http\Request;

/**
 * HTTP protocol hygiene: unusual methods, oversized targets, access-control bypass headers,
 * missing Host, and Log4Shell/Shellshock sprayed through arbitrary headers.
 */
final class ProtocolDetector implements RequestDetector
{
    public function __construct(private readonly Config $config)
    {
    }

    public function inspectRequest(Request $request): array
    {
        $out = [];
        $method = $request->method;
        $allowed = array_map('strtoupper', $this->config->list('protocol.allowed_methods'));
        if (!preg_match('/^[A-Z]{1,20}$/D', $method)) {
            $out[] = new Signal('protocol.malformed_method', 'protocol', 80.0, 'Malformed HTTP method', 'method', Signal::excerpt($method));
        } elseif (in_array($method, ['TRACE', 'TRACK', 'DEBUG'], true)) {
            $out[] = new Signal('protocol.debug_method', 'protocol', 70.0, "{$method} method (cross-site tracing / debug interfaces)", 'method', $method);
        } elseif (!in_array($method, $allowed, true)) {
            $out[] = new Signal('protocol.method_not_allowed', 'protocol', 40.0, "HTTP method {$method} is not allowed", 'method', $method);
        }

        $maxUri = $this->config->int('protocol.max_uri_length');
        if ($maxUri > 0 && strlen($request->uri) > $maxUri) {
            $out[] = new Signal('protocol.uri_too_long', 'protocol', 30.0, 'Request target exceeds ' . $maxUri . ' bytes', 'uri', Signal::excerpt($request->uri, 0, 60));
        }
        if (str_contains($request->path, "\0")) {
            $out[] = new Signal('protocol.null_byte_path', 'protocol', 80.0, 'NUL byte in request path', 'path', Signal::excerpt($request->path));
        }

        if (!$request->hasHeader('host') && $request->protocol !== 'HTTP/1.0') {
            $out[] = new Signal('protocol.missing_host', 'protocol', 20.0, 'Request without Host header', 'header:host');
        }
        $expected = $this->config->list('protocol.expected_hosts');
        if ($expected !== [] && $request->hasHeader('host')) {
            $host = preg_replace('/:\d+$/', '', $request->host()) ?? '';
            $ok = false;
            foreach ($expected as $pattern) {
                $pattern = strtolower((string) $pattern);
                if ($host === $pattern || (str_starts_with($pattern, '*.') && str_ends_with($host, substr($pattern, 1)))) {
                    $ok = true;
                    break;
                }
            }
            if (!$ok) {
                $out[] = new Signal('protocol.unexpected_host', 'protocol', 30.0, 'Host header does not name this site (IP scanning or host header injection)', 'header:host', Signal::excerpt($request->host()));
            }
        }

        // Headers that override the routed URL or method behind some frameworks/proxies.
        foreach (['x-original-url', 'x-rewrite-url'] as $h) {
            if ($request->hasHeader($h)) {
                $out[] = new Signal('protocol.url_override', 'protocol', 50.0, "{$h} header (access control bypass technique)", 'header:' . $h, Signal::excerpt($request->header($h)));
            }
        }
        $override = strtoupper($request->header('x-http-method-override') ?: $request->header('x-http-method') ?: $request->header('x-method-override'));
        if ($override !== '' && in_array($override, ['TRACE', 'TRACK', 'DEBUG', 'CONNECT'], true)) {
            $out[] = new Signal('protocol.method_override', 'protocol', 60.0, "Method override to {$override}", 'header:x-http-method-override', $override);
        }

        // Cheap sweep of every header for payloads that scanners spray into arbitrary headers.
        foreach ($request->headers as $name => $value) {
            if (str_contains($value, '${') && preg_match('/\$\{(?:[^}]*\$\{)*[^}]*?j[^}]*?n[^}]*?d[^}]*?i[^}]*?:/i', $value)) {
                $out[] = new Signal('code.jndi', 'code', 100.0, 'JNDI lookup in a request header (Log4Shell)', 'header:' . $name, Signal::excerpt($value));
            } elseif (str_contains($value, '() {') && preg_match('/^\s*\(\s*\)\s*\{/', $value)) {
                $out[] = new Signal('command.shellshock', 'command', 100.0, 'Shellshock function definition in a request header', 'header:' . $name, Signal::excerpt($value));
            }
        }

        return $out;
    }
}
