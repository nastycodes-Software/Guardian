<?php

declare(strict_types=1);

namespace Guardian\Storage;

use Guardian\Config;
use Guardian\Support\Secret;

final class StoreFactory
{
    public static function storagePath(Config $config): string
    {
        $path = $config->get('storage.path');
        if (is_string($path) && $path !== '') {
            return rtrim(str_replace('\\', '/', $path), '/');
        }

        return str_replace('\\', '/', dirname(__DIR__, 2)) . '/var';
    }

    /** The driver "auto" resolves to: SQLite when pdo_sqlite is present, else the file store. */
    public static function driver(Config $config): string
    {
        $driver = (string) $config->get('storage.driver');
        if ($driver !== 'auto') {
            return $driver;
        }

        return extension_loaded('pdo_sqlite') ? 'sqlite' : 'file';
    }

    public static function create(Config $config): Store
    {
        $base = self::storagePath($config);

        return match (self::driver($config)) {
            'memory' => new MemoryStore(),
            'apcu' => new ApcuStore(),
            // The database name is derived from the secret, so it cannot be guessed and fetched
            // should the storage directory ever be served by a web server that ignores .htaccess.
            'sqlite' => new SqliteStore($base . '/state-' . Secret::derivedName($config, $base, 'sqlite') . '.sqlite'),
            default => new FileStore($base . '/state'),
        };
    }
}
