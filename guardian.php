<?php

/*
 * Guardian bootstrap.
 *
 * Zero-code installation: point PHP's auto_prepend_file at this file, e.g. in php.ini,
 * .user.ini or a PHP-FPM pool:
 *
 *     auto_prepend_file = /path/to/guardian/guardian.php
 *
 * or require it as the first line of your front controller:
 *
 *     require '/path/to/guardian/guardian.php';
 *
 * The configuration file is taken from the GUARDIAN_CONFIG environment variable, or
 * config/guardian.php next to this file. Without one, secure defaults apply.
 */

declare(strict_types=1);

if (version_compare(PHP_VERSION, '8.1.0', '<')) {
    error_log('[guardian] PHP 8.1 or newer is required; protection is disabled.');

    return;
}

if (!class_exists(\Guardian\Guardian::class, false)) {
    require_once __DIR__ . '/src/autoload.php';
}

\Guardian\Guardian::protect();
