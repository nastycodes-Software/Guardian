<?php

declare(strict_types=1);

/*
 * Standalone PSR-4 autoloader for installations without Composer.
 */
spl_autoload_register(static function (string $class): void {
    if (strncmp($class, 'Guardian\\', 9) !== 0) {
        return;
    }
    $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, 9)) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
