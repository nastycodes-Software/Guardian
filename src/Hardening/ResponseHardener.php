<?php

declare(strict_types=1);

namespace Guardian\Hardening;

use Guardian\Config;

/**
 * Adds conservative security headers to every response the application sends, without
 * overriding headers the application set itself, and tightens session cookie defaults.
 */
final class ResponseHardener
{
    public function __construct(private readonly Config $config)
    {
    }

    public function install(bool $secure): void
    {
        if (!$this->config->bool('headers.enabled')) {
            return;
        }
        if ($this->config->bool('headers.session_hardening') && session_status() === PHP_SESSION_NONE) {
            @ini_set('session.cookie_httponly', '1');
            @ini_set('session.use_strict_mode', '1');
            @ini_set('session.use_only_cookies', '1');
            if ($secure) {
                @ini_set('session.cookie_secure', '1');
            }
        }
        header_register_callback(function () use ($secure): void {
            $this->apply($secure);
        });
    }

    /** Apply to the current header list (also usable from framework adapters). */
    public function apply(bool $secure): void
    {
        $present = [];
        foreach (headers_list() as $line) {
            $present[strtolower(trim(explode(':', $line, 2)[0]))] = true;
        }
        foreach ($this->config->list('headers.remove') as $name) {
            header_remove((string) $name);
        }
        foreach ((array) $this->config->get('headers.set', []) as $name => $value) {
            if ($value !== null && $value !== '' && !isset($present[strtolower((string) $name)])) {
                header($name . ': ' . $value);
            }
        }
        $hsts = $this->config->get('headers.hsts');
        if ($secure && is_string($hsts) && $hsts !== '' && !isset($present['strict-transport-security'])) {
            header('Strict-Transport-Security: ' . $hsts);
        }
    }

    /**
     * The headers that would be added, for adapters that build their own response objects.
     *
     * @param array<string, string> $existing lower-cased names
     * @return array<string, string>
     */
    public function headersFor(array $existing, bool $secure): array
    {
        $out = [];
        foreach ((array) $this->config->get('headers.set', []) as $name => $value) {
            if ($value !== null && $value !== '' && !isset($existing[strtolower((string) $name)])) {
                $out[(string) $name] = (string) $value;
            }
        }
        $hsts = $this->config->get('headers.hsts');
        if ($secure && is_string($hsts) && $hsts !== '' && !isset($existing['strict-transport-security'])) {
            $out['Strict-Transport-Security'] = $hsts;
        }

        return $out;
    }
}
