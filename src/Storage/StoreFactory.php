<?php

declare(strict_types=1);

namespace Guardian\Storage;

use Guardian\Config;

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

    public static function create(Config $config): Store
    {
        $base = self::storagePath($config);

        return match ((string) $config->get('storage.driver')) {
            'memory' => new MemoryStore(),
            'apcu' => new ApcuStore(),
            'sqlite' => new SqliteStore($base . '/guardian.sqlite'),
            default => new FileStore($base . '/state'),
        };
    }
}
