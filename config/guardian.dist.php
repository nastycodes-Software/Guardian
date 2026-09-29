<?php

/*
 * Guardian configuration.
 *
 * Copy to config/guardian.php (or run `php bin/guardian install`) and adjust. Everything not
 * set here falls back to the secure defaults in src/Config.php; see docs/configuration.md for
 * every option. This file is plain PHP, so you may use environment variables or closures.
 */

return [
    // protect = enforce, monitor = log what would happen without interfering (useful while
    // tuning a site with unusual traffic), off = disabled
    'mode' => 'protect',

    // Behind a reverse proxy / load balancer / CDN? List its addresses, otherwise every
    // visitor appears to come from the proxy. Example: ['10.0.0.0/8', '172.16.0.0/12'].
    'trusted_proxies' => [],
    // 'client_ip_header' => 'CF-Connecting-IP', // when behind Cloudflare (with trusted_proxies set)

    'storage' => [
        'driver' => 'auto', // sqlite when pdo_sqlite is available, otherwise one file per client
        // Keep state outside the web root when you can, e.g. '/var/lib/guardian'.
        'path' => null,
    ],

    'allow' => [
        'ips' => [
            // '203.0.113.7',        // your office / monitoring
        ],
        'paths' => [
            // '#^/health$#',
        ],
    ],

    'thresholds' => [
        'block' => 70,
        'challenge' => 60,
        'ban' => 150,
    ],

    'rate_limit' => [
        'max' => 300, // PHP requests per minute per client
    ],

    // Signals to ignore for specific paths/inputs (false positive tuning). Examples:
    'exceptions' => [
        // A CMS editor that legitimately posts HTML and code samples:
        // ['path' => '#^/admin/posts/#', 'inputs' => ['body:content'], 'signals' => ['xss.*', 'sqli.statement']],
        // A field that accepts URLs to internal hosts by design:
        // ['path' => '#^/api/webhooks#', 'signals' => ['ssrf.internal']],
    ],

    // Virtual patches for your application (see docs/rules.md):
    'rules' => [
        // ['id' => 'admin-from-office-only', 'path' => '#^/admin#', 'not_ip' => ['203.0.113.0/24'], 'score' => 100, 'message' => 'Admin area restricted'],
    ],

    'response' => [
        'contact' => null, // e.g. 'security@example.com', shown on block pages
    ],

    'headers' => [
        'enabled' => true,
        // 'hsts' => 'max-age=31536000; includeSubDomains', // only once the whole site is on HTTPS
    ],
];
