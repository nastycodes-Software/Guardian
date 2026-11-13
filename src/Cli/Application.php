<?php

declare(strict_types=1);

namespace Guardian\Cli;

use Guardian\Analysis\Analyzer;
use Guardian\Behavior\ClientTracker;
use Guardian\Challenge\ProofOfWork;
use Guardian\Config;
use Guardian\Engine;
use Guardian\Guardian;
use Guardian\Http\Request;
use Guardian\Management\Audit\AuditTrail;
use Guardian\Report\HtmlReport;
use Guardian\Storage\MemoryStore;
use Guardian\Storage\StoreFactory;

/**
 * Command line interface: installation, inspection of decisions, ban management, reporting,
 * self-test and benchmarking.
 */
final class Application
{
    private const COMMANDS = [
        'install' => 'Create config/guardian.php and show how to enable Guardian [--mode=protect|monitor] [--storage=PATH] [--webroot=DIR --write-user-ini]',
        'status' => 'Show configuration, storage health and recent activity',
        'check' => 'Explain the decision for a request: check "GET /path?x=1" [--header="Name: value"]... [--body=DATA] [--ip=IP] [--json]',
        'bans' => 'List active bans [--json]',
        'ban' => 'Ban a client: ban IP [SECONDS] [--reason=TEXT]',
        'unban' => 'Lift a ban and reset the threat score: unban IP',
        'client' => 'Show the tracked state of a client: client IP [--json]',
        'log' => 'Show recent events [--limit=N] [--action=block|ban|challenge|throttle|allow] [--ip=IP] [--since=UNIX_TIME] [--json]',
        'report' => 'Summarise events [--days=N] [--json] [--html=FILE for a self-contained HTML report, - for standard output]',
        'purge' => 'Delete expired state and old log files',
        'selftest' => 'Verify the installation and detection engine',
        'bench' => 'Measure per-request overhead [--iterations=N]',
        'version' => 'Print the version',
    ] + ManagementCommands::COMMANDS;

    /** @var resource */
    private $out;
    private Config $config;
    private ?string $configFile;

    /** @param resource|null $out */
    public function __construct(?string $configFile = null, $out = null)
    {
        $this->out = $out ?? STDOUT;
        $this->configFile = $configFile ?? Guardian::defaultConfigFile();
    }

    /** @param list<string> $argv */
    public function run(array $argv): int
    {
        array_shift($argv);
        [$args, $opts] = self::parse($argv);
        if (isset($opts['config'])) {
            $this->configFile = (string) $opts['config'];
        }
        $command = array_shift($args) ?? 'help';

        try {
            $management = new ManagementCommands($this->configFile, fn (string $text): int => $this->line($text));
            $this->config = Config::fromFile($this->configFile);

            return match ($command) {
                'install' => $this->install($opts),
                'status' => $this->status(),
                'check' => $this->check($args, $opts),
                'bans' => $this->bans(isset($opts['json'])),
                'ban' => $this->ban($args, $opts),
                'unban' => $this->unban($args),
                'client' => $this->client($args, isset($opts['json'])),
                'log' => $this->log($opts),
                'report' => $this->report($opts),
                'purge' => $this->purge(),
                'selftest' => $this->selftest(),
                'bench' => $this->bench($opts),
                'policy' => $management->policy($args, $opts),
                'audit' => $management->audit($args, $opts),
                'health' => $management->health($opts),
                'events' => $management->events($opts),
                'clients' => $management->clients($opts),
                'config' => $management->config($args),
                'version', '--version', '-V' => $this->line('Guardian ' . Guardian::VERSION) ?: 0,
                default => $this->help(),
            };
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Error: ' . $e->getMessage() . PHP_EOL);

            return 1;
        }
    }

    private function help(): int
    {
        $this->line('Guardian ' . Guardian::VERSION . ' - self-contained security layer for PHP applications');
        $this->line('');
        $this->line('Usage: php bin/guardian <command> [options]   (global option: --config=FILE)');
        $this->line('');
        foreach (self::COMMANDS as $name => $desc) {
            $this->line(sprintf('  %-9s %s', $name, $desc));
        }

        return 0;
    }

    // --------------------------------------------------------------------------------------

    /** @param array<string, string|true> $opts */
    private function install(array $opts): int
    {
        $root = dirname(__DIR__, 2);
        $target = $root . '/config/guardian.php';
        $mode = (string) ($opts['mode'] ?? 'protect');
        if (!in_array($mode, ['protect', 'monitor'], true)) {
            throw new \InvalidArgumentException('--mode must be protect or monitor');
        }
        if (is_file($target)) {
            $this->line("Configuration already exists: {$target} (left unchanged)");
        } else {
            $dist = (string) file_get_contents($root . '/config/guardian.dist.php');
            $dist = str_replace("'mode' => 'protect',", "'mode' => '{$mode}',", $dist);
            if (isset($opts['storage']) && is_string($opts['storage'])) {
                $dist = str_replace("'path' => null,\n    ],", "'path' => " . var_export(rtrim($opts['storage'], '/\\'), true) . ",\n    ],", $dist);
            }
            file_put_contents($target, $dist);
            $this->line("Created {$target} (mode: {$mode})");
        }
        $this->config = Config::fromFile($target);

        $storage = StoreFactory::storagePath($this->config);
        StoreFactory::create($this->config);
        $secret = Guardian::resolveSecret($this->config, $storage);
        $this->line("Storage ready: {$storage}" . (strlen($secret) >= 32 ? ' (secret generated)' : ''));

        $bootstrap = str_replace('\\', '/', $root . '/guardian.php');
        $webroot = isset($opts['webroot']) && is_string($opts['webroot']) ? rtrim($opts['webroot'], '/\\') : null;
        if ($webroot !== null) {
            $real = realpath($webroot);
            $storageReal = realpath($storage);
            if ($real !== false && $storageReal !== false && str_starts_with(str_replace('\\', '/', $storageReal), str_replace('\\', '/', $real))) {
                $this->line("WARNING: the storage directory is inside the web root. It is protected by deny files and");
                $this->line("         non-downloadable file formats, but placing it outside the web root is safer (--storage=PATH).");
            }
            if (isset($opts['write-user-ini'])) {
                $ini = $webroot . '/.user.ini';
                $existing = is_file($ini) ? (string) file_get_contents($ini) : '';
                if (str_contains($existing, 'auto_prepend_file')) {
                    $this->line("{$ini} already sets auto_prepend_file - not modified. Chain Guardian manually.");
                } else {
                    file_put_contents($ini, rtrim($existing) . ($existing !== '' ? "\n" : '') . "; Added by Guardian\nauto_prepend_file = \"{$bootstrap}\"\n");
                    $this->line("Wrote auto_prepend_file to {$ini} (PHP-FPM/CGI pick this up within user_ini.cache_ttl, default 5 minutes)");
                }
            }
        }

        $this->line('');
        $this->line('Enable Guardian with ONE of:');
        $this->line("  php.ini / FPM pool : auto_prepend_file = \"{$bootstrap}\"");
        $this->line("  .user.ini          : auto_prepend_file = \"{$bootstrap}\"");
        $this->line("  Apache mod_php     : php_value auto_prepend_file \"{$bootstrap}\"");
        $this->line("  front controller   : require '{$bootstrap}';   (first line)");
        $this->line('');
        $this->line('Then run: php bin/guardian selftest');

        return 0;
    }

    private function status(): int
    {
        $c = $this->config;
        $storage = StoreFactory::storagePath($c);
        $this->line('Guardian ' . Guardian::VERSION . ' on PHP ' . PHP_VERSION);
        $this->line('Config file : ' . ($this->configFile !== null && is_file($this->configFile) ? $this->configFile : '(none - built-in defaults)'));
        $this->line('Mode        : ' . $c->mode());
        $this->line('Storage     : ' . StoreFactory::driver($c) . ' @ ' . $storage . (is_writable($storage) ? '' : '  [NOT WRITABLE]'));
        $this->line('Thresholds  : block ' . $c->get('thresholds.block') . ', challenge ' . $c->get('thresholds.challenge') . ', ban ' . $c->get('thresholds.ban'));
        $this->line('Rate limit  : ' . ($c->bool('rate_limit.enabled') ? $c->get('rate_limit.max') . '/' . $c->get('rate_limit.window') . 's, login ' . $c->get('rate_limit.login.max') . '/' . $c->get('rate_limit.login.window') . 's' : 'disabled'));
        $this->line('Proxies     : ' . ($c->list('trusted_proxies') === [] ? 'none trusted (REMOTE_ADDR used)' : implode(', ', $c->list('trusted_proxies'))));
        $disabled = array_keys(array_filter((array) $c->get('detectors'), static fn ($v) => !$v));
        $this->line('Detectors   : ' . ($disabled === [] ? 'all enabled' : 'disabled: ' . implode(', ', $disabled)));

        $store = StoreFactory::create($c);
        $now = microtime(true);
        $clients = 0;
        $bans = 0;
        foreach ($store->scan('c:') as $state) {
            $clients++;
            if (ClientTracker::isBanned($state, $now)) {
                $bans++;
            }
        }
        $this->line("Clients     : {$clients} tracked, {$bans} banned");
        $counts = [];
        $since = time() - 86400;
        foreach ($this->guardian()->eventLog()->read(2) as $e) {
            if (strtotime((string) $e['time']) >= $since) {
                $counts[$e['action']] = ($counts[$e['action']] ?? 0) + 1;
            }
        }
        ksort($counts);
        $this->line('Last 24h    : ' . ($counts === [] ? 'no events' : implode(', ', array_map(static fn ($k, $v) => "{$v} {$k}", array_keys($counts), $counts))));

        return 0;
    }

    /**
     * @param list<string> $args
     * @param array<string, string|true> $opts
     */
    private function check(array $args, array $opts): int
    {
        $line = trim(implode(' ', $args));
        if ($line === '') {
            throw new \InvalidArgumentException('Usage: check "GET /path?x=1" [--header="User-Agent: x"] [--body=DATA] [--ip=IP]');
        }
        $parts = preg_split('/\s+/', $line, 2) ?: [];
        [$method, $uri] = count($parts) === 2 ? $parts : ['GET', $parts[0]];
        $headers = [
            'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36',
            'Accept' => 'text/html,application/xhtml+xml,*/*;q=0.8',
            'Accept-Language' => 'en-US,en;q=0.9',
            'Accept-Encoding' => 'gzip, deflate, br',
        ];
        foreach (self::multi($opts, 'header') as $h) {
            [$k, $v] = array_map('trim', explode(':', $h, 2) + [1 => '']);
            $headers[$k] = $v;
        }
        $config = $this->config->with(['storage' => ['driver' => 'memory'], 'challenge' => ['verify_crawlers' => false]]);
        $engine = new Engine($config, new MemoryStore(), new Analyzer($config));
        $body = isset($opts['body']) && is_string($opts['body']) ? $opts['body'] : [];
        $request = Request::create($method, $uri, $headers, $body, [], is_string($opts['ip'] ?? null) ? $opts['ip'] : '203.0.113.10', $config);
        $decision = $engine->process($request);
        $analysis = $engine->lastAnalysis();
        if (isset($opts['json'])) {
            $this->json([
                'action' => $decision->action->value,
                'enforced' => $decision->enforced,
                'allowed' => $decision->isAllowed(),
                'reason' => $decision->reason,
                'request_score' => round($decision->requestScore, 1),
                'client_score' => round($decision->clientScore, 1),
                'thresholds' => ['block' => $config->get('thresholds.block'), 'challenge' => $config->get('thresholds.challenge'), 'ban' => $config->get('thresholds.ban')],
                'inputs' => $analysis?->inputCount,
                'duration_ms' => $analysis === null ? null : round($analysis->durationMs, 3),
                'signals' => array_map(static fn ($s) => ['id' => $s->id, 'score' => $s->score, 'message' => $s->message, 'location' => $s->location, 'evidence' => $s->evidence], $decision->signals),
            ]);

            return $decision->isAllowed() ? 0 : 2;
        }

        $this->line(sprintf('Decision      : %s%s', strtoupper($decision->action->value), $decision->enforced ? '' : ' (monitor mode: not enforced)'));
        $this->line('Reason        : ' . $decision->reason);
        $this->line(sprintf('Request score : %.1f  (block at %s)', $decision->requestScore, $config->get('thresholds.block')));
        $this->line(sprintf('Client score  : %.1f  (challenge at %s, ban at %s) - for a fresh client', $decision->clientScore, $config->get('thresholds.challenge'), $config->get('thresholds.ban')));
        if ($analysis !== null) {
            $this->line(sprintf('Inspected     : %d inputs in %.3f ms', $analysis->inputCount, $analysis->durationMs));
        }
        if ($decision->signals !== []) {
            $this->line('Signals:');
            foreach ($decision->signals as $s) {
                $this->line(sprintf('  %5.1f  %-28s %s', $s->score, $s->id, $s->message));
                $this->line(sprintf('         at %s: %s', $s->location ?: '-', $s->evidence));
            }
        }

        return $decision->isAllowed() ? 0 : 2;
    }

    private function bans(bool $json = false): int
    {
        $now = microtime(true);
        $rows = [];
        foreach (StoreFactory::create($this->config)->scan('c:') as $key => $state) {
            if (ClientTracker::isBanned($state, $now)) {
                $rows[] = [substr($key, 2), (string) ($state['ip'] ?? ''), Engine::duration((int) ((float) $state['ban'] - $now)), (int) ($state['strikes'] ?? 0), (string) ($state['banReason'] ?? ''), (int) ((float) $state['ban'] - $now)];
            }
        }
        if ($json) {
            usort($rows, static fn ($a, $b) => $b[5] <=> $a[5]);

            return $this->json(array_map(static fn ($r) => ['client' => $r[0], 'ip' => $r[1], 'remaining' => $r[5], 'strikes' => $r[3], 'reason' => $r[4]], $rows));
        }
        if ($rows === []) {
            $this->line('No active bans.');

            return 0;
        }
        usort($rows, static fn ($a, $b) => strcmp($a[0], $b[0]));
        $this->line(sprintf('%-40s %-9s %-7s %s', 'CLIENT', 'REMAINING', 'STRIKES', 'REASON'));
        foreach ($rows as $r) {
            $this->line(sprintf('%-40s %-9s %-7d %s', $r[0], $r[2], $r[3], mb_strimwidth($r[4], 0, 90, '…')));
        }

        return 0;
    }

    /**
     * @param list<string> $args
     * @param array<string, string|true> $opts
     */
    private function ban(array $args, array $opts): int
    {
        $ip = $args[0] ?? '';
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            throw new \InvalidArgumentException('Usage: ban IP [SECONDS] [--reason=TEXT]');
        }
        $seconds = max(1, (int) ($args[1] ?? 3600));
        $reason = is_string($opts['reason'] ?? null) ? $opts['reason'] : 'manual ban';
        $this->guardian()->engine()->ban($ip, $seconds, $reason);
        $this->audit('client.ban', $ip, ['seconds' => $seconds, 'reason' => $reason]);
        $this->line("Banned {$ip} for " . Engine::duration($seconds) . '.');

        return 0;
    }

    /** @param list<string> $args */
    private function unban(array $args): int
    {
        $ip = $args[0] ?? '';
        if ($ip === '') {
            throw new \InvalidArgumentException('Usage: unban IP');
        }
        $ok = $this->guardian()->engine()->unban($ip);
        if ($ok) {
            $this->audit('client.unban', $ip);
        }
        $this->line($ok ? "Lifted ban and reset threat score for {$ip}." : "No state found for {$ip}.");

        return $ok ? 0 : 1;
    }

    /** @param list<string> $args */
    private function client(array $args, bool $json = false): int
    {
        $ip = $args[0] ?? '';
        $engine = $this->guardian()->engine();
        $state = $engine->clientState($ip);
        if ($json) {
            $now = microtime(true);

            return $this->json($state === null ? ['client' => $ip, 'known' => false] : [
                'client' => $engine->clientKey($ip),
                'known' => true,
                'score' => round((float) ($state['rep'] ?? 0), 1),
                'requests' => (int) ($state['n'] ?? 0),
                'blocked' => (int) ($state['blocked'] ?? 0),
                'banned' => ClientTracker::isBanned($state, $now),
                'ban_remaining' => ClientTracker::isBanned($state, $now) ? (int) ((float) $state['ban'] - $now) : 0,
                'ban_reason' => (string) ($state['banReason'] ?? ''),
                'strikes' => (int) ($state['strikes'] ?? 0),
                'not_found' => round((float) ($state['nf'] ?? 0), 1),
                'auth_failures' => round((float) ($state['af'] ?? 0), 1),
                'categories' => array_keys((array) ($state['cats'] ?? [])),
                'last_seen' => isset($state['last']) ? (int) $state['last'] : null,
                'user_agent' => (string) ($state['ua'] ?? ''),
            ]);
        }
        if ($state === null) {
            $this->line("No state for {$ip} (never seen, or expired).");

            return 1;
        }
        $now = microtime(true);
        $this->line('Client       : ' . $engine->clientKey($ip));
        $this->line(sprintf('Threat score : %.1f', (float) ($state['rep'] ?? 0)));
        $this->line('Requests     : ' . (int) ($state['n'] ?? 0) . ' (blocked: ' . (int) ($state['blocked'] ?? 0) . ')');
        $this->line('Banned       : ' . (ClientTracker::isBanned($state, $now) ? 'yes, ' . Engine::duration((int) ((float) $state['ban'] - $now)) . ' remaining - ' . ($state['banReason'] ?? '') : 'no'));
        $this->line('Strikes      : ' . (int) ($state['strikes'] ?? 0));
        $this->line(sprintf('404 counter  : %.1f   auth failures: %.1f', (float) ($state['nf'] ?? 0), (float) ($state['af'] ?? 0)));
        $cats = array_keys((array) ($state['cats'] ?? []));
        $this->line('Categories   : ' . ($cats === [] ? '-' : implode(', ', $cats)));
        if (isset($state['last'])) {
            $this->line('Last seen    : ' . date('c', (int) $state['last']));
        }
        if (isset($state['ua'])) {
            $this->line('User-Agent   : ' . $state['ua']);
        }

        return 0;
    }

    /** @param array<string, string|true> $opts */
    private function log(array $opts): int
    {
        $limit = max(1, (int) ($opts['limit'] ?? 30));
        $filterAction = is_string($opts['action'] ?? null) ? $opts['action'] : null;
        $filterIp = is_string($opts['ip'] ?? null) ? $opts['ip'] : null;
        $since = is_string($opts['since'] ?? null) ? (int) $opts['since'] : null;
        $buffer = [];
        foreach ($this->guardian()->eventLog()->read(7) as $e) {
            if (($filterAction !== null && ($e['action'] ?? '') !== $filterAction) || ($filterIp !== null && ($e['ip'] ?? '') !== $filterIp)) {
                continue;
            }
            if ($since !== null && strtotime((string) ($e['time'] ?? '')) <= $since) {
                continue;
            }
            $buffer[] = $e;
            if (count($buffer) > $limit) {
                array_shift($buffer);
            }
        }
        if (isset($opts['json'])) {
            return $this->json($buffer);
        }
        foreach ($buffer as $e) {
            $sig = $e['signals'][0]['id'] ?? '';
            $this->line(sprintf(
                '%s %-9s%s %-15s %-6s %s  [%s] %s',
                substr((string) $e['time'], 0, 19),
                $e['action'],
                ($e['enforced'] ?? true) ? ' ' : '*',
                $e['ip'] ?? '',
                $e['method'] ?? '',
                mb_strimwidth((string) ($e['uri'] ?? ''), 0, 60, '…'),
                $e['incident'] ?? '',
                $sig !== '' ? $sig : (string) ($e['reason'] ?? ''),
            ));
        }
        if ($buffer === []) {
            $this->line('No matching events.');
        } elseif (array_filter($buffer, static fn ($e) => !($e['enforced'] ?? true)) !== []) {
            $this->line('* = monitor mode, not enforced');
        }

        return 0;
    }

    /** @param array<string, string|true> $opts */
    private function report(array $opts): int
    {
        $days = max(1, (int) ($opts['days'] ?? 1));
        if (isset($opts['html'])) {
            return $this->htmlReport($days, $opts['html']);
        }
        $now = time();
        $since = $now - $days * 86400;
        $actions = $ips = $signals = $cats = $timeline = [];
        $total = 0;
        // Hourly buckets up to two days, daily ones beyond.
        $bucket = $days <= 2 ? 3600 : 86400;
        foreach ($this->guardian()->eventLog()->read($days + 1) as $e) {
            $time = strtotime((string) $e['time']);
            if ($time < $since) {
                continue;
            }
            $total++;
            $actions[$e['action']] = ($actions[$e['action']] ?? 0) + 1;
            $ip = (string) ($e['ip'] ?? '');
            $ips[$ip] = ($ips[$ip] ?? 0) + 1;
            foreach ((array) ($e['signals'] ?? []) as $s) {
                $signals[$s['id']] = ($signals[$s['id']] ?? 0) + 1;
                $cats[$s['category']] = ($cats[$s['category']] ?? 0) + 1;
            }
            $slot = (int) (intdiv((int) $time, $bucket) * $bucket);
            $timeline[$slot][$e['action']] = ($timeline[$slot][$e['action']] ?? 0) + 1;
        }
        if (isset($opts['json'])) {
            $top = static function (array $data): array {
                arsort($data);

                return array_map(static fn ($k, $v) => ['key' => (string) $k, 'count' => $v], array_keys(array_slice($data, 0, 15, true)), array_slice($data, 0, 15, true));
            };
            $series = [];
            for ($slot = intdiv($since, $bucket) * $bucket; $slot <= $now; $slot += $bucket) {
                $series[] = ['time' => $slot] + ($timeline[$slot] ?? []);
            }

            return $this->json([
                'days' => $days,
                'since' => $since,
                'until' => $now,
                'mode' => $this->config->mode(),
                'total' => $total,
                'actions' => $actions,
                'categories' => $top($cats),
                'signals' => $top($signals),
                'clients' => $top($ips),
                'bucket' => $bucket,
                'timeline' => $series,
            ]);
        }
        $this->line("Events in the last {$days} day(s): {$total}");
        foreach (['Actions' => $actions, 'Attack categories' => $cats, 'Top signals' => $signals, 'Top clients' => $ips] as $title => $data) {
            arsort($data);
            $this->line('');
            $this->line($title . ':');
            foreach (array_slice($data, 0, 10, true) as $k => $v) {
                $this->line(sprintf('  %6d  %s', $v, $k));
            }
        }

        return 0;
    }

    private function htmlReport(int $days, string|bool $target): int
    {
        if (!is_string($target) || $target === '') {
            throw new \InvalidArgumentException('--html needs a file name: report --html=FILE [--days=N]');
        }
        $days = min($days, 31);
        $now = time();
        $since = $now - $days * 86400;
        $events = $hosts = [];
        foreach ($this->guardian()->eventLog()->read($days + 1) as $e) {
            if (strtotime((string) ($e['time'] ?? '')) < $since) {
                continue;
            }
            $events[] = $e;
            $host = strtolower((string) ($e['host'] ?? ''));
            if ($host !== '') {
                $hosts[$host] = ($hosts[$host] ?? 0) + 1;
            }
        }
        $bans = [];
        foreach (StoreFactory::create($this->config)->scan('c:') as $key => $state) {
            if (ClientTracker::isBanned($state, (float) $now)) {
                $bans[] = [
                    'client' => (string) ($state['ip'] ?? substr($key, 2)),
                    'remaining' => (int) ((float) $state['ban'] - $now),
                    'strikes' => (int) ($state['strikes'] ?? 0),
                    'reason' => (string) ($state['banReason'] ?? ''),
                ];
            }
        }
        usort($bans, static fn ($a, $b) => $b['remaining'] <=> $a['remaining']);
        arsort($hosts);
        $root = $this->config->get('platform_root');
        $site = match (true) {
            $hosts !== [] => (string) array_key_first($hosts),
            is_string($root) && $root !== '' => basename(rtrim($root, '/\\')),
            default => 'Guardian',
        };

        $html = (new HtmlReport($events, $bans, $site, $this->config->mode(), $days, $now, Guardian::VERSION))->render();
        if ($target === '-') {
            // For tools that fetch the report (the Guardian desktop app over SSH). Every logged
            // value in it is escaped, so it passes no control characters to a terminal.
            fwrite($this->out, $html);

            return 0;
        }
        if (@file_put_contents($target, $html) === false) {
            throw new \RuntimeException("Cannot write {$target}");
        }
        @chmod($target, 0640); // the report lists client addresses and request details
        $this->line(sprintf('Wrote %s (%d events, %d active bans, last %d day(s)).', $target, count($events), count($bans), $days));

        return 0;
    }

    private function purge(): int
    {
        $g = $this->guardian();
        $n = $g->engine()->store()->purge();
        $logs = $g->eventLog()->rotate();
        $this->line("Removed {$n} expired state records and {$logs} old log files.");

        return 0;
    }

    private function selftest(): int
    {
        $ok = true;
        $report = function (bool $pass, string $what) use (&$ok): void {
            $ok = $ok && $pass;
            $this->line(($pass ? '  [ok]   ' : '  [FAIL] ') . $what);
        };
        $this->line('Environment');
        $report(version_compare(PHP_VERSION, '8.1.0', '>='), 'PHP ' . PHP_VERSION . ' (>= 8.1 required)');
        $report(function_exists('mb_check_encoding'), 'mbstring extension');
        $storage = StoreFactory::storagePath($this->config);
        try {
            $store = StoreFactory::create($this->config);
            $store->set('selftest', ['t' => time()], 60);
            $report(($store->get('selftest')['t'] ?? null) !== null, 'storage read/write (' . StoreFactory::driver($this->config) . ' @ ' . $storage . ')');
            $store->delete('selftest');
        } catch (\Throwable $e) {
            $report(false, 'storage: ' . $e->getMessage());
        }
        try {
            $secret = Guardian::resolveSecret($this->config, $storage);
            $pow = new ProofOfWork($secret);
            $token = $pow->issue('selftest', 8, 60);
            $nonce = ProofOfWork::solve($token, 8);
            $report($nonce !== null && $pow->verify($token, $nonce, 'selftest') === null, 'secret and proof-of-work round trip');
        } catch (\Throwable $e) {
            $report(false, 'secret: ' . $e->getMessage());
        }
        if (is_string($this->config->get('storage.path')) === false) {
            $this->line('  [info] storage lives inside the Guardian directory; ensure it is not web-accessible or set storage.path');
        }

        $this->line('Detection');
        $config = $this->config->with(['mode' => 'protect', 'storage' => ['driver' => 'memory'], 'rate_limit' => ['enabled' => false], 'challenge' => ['verify_crawlers' => false]]);
        $attacks = [
            'GET /?id=1%27%20OR%20%271%27%3D%271' => 'SQL injection',
            'GET /?q=%3Cscript%3Ealert(1)%3C/script%3E' => 'XSS',
            'GET /?file=../../../../etc/passwd' => 'path traversal',
            'GET /?host=127.0.0.1;cat%20/etc/passwd' => 'command injection',
            'GET /.env' => 'environment file probe',
        ];
        foreach ($attacks as $req => $what) {
            [$m, $u] = explode(' ', $req, 2);
            $engine = new Engine($config, new MemoryStore(), new Analyzer($config));
            $d = $engine->process(Request::create($m, $u, ['User-Agent' => 'Mozilla/5.0', 'Accept' => '*/*'], [], [], '198.51.100.1', $config));
            $report(!$d->isAllowed(), "blocks {$what}");
        }
        $benign = ['GET /?name=O%27Reilly%20and%20sons', 'GET /search?q=rock+%26+roll', 'GET /blog/2024/hello-world?utm_source=newsletter'];
        foreach ($benign as $req) {
            [$m, $u] = explode(' ', $req, 2);
            $engine = new Engine($config, new MemoryStore(), new Analyzer($config));
            $d = $engine->process(Request::create($m, $u, ['User-Agent' => 'Mozilla/5.0', 'Accept' => '*/*'], [], [], '198.51.100.1', $config));
            $report($d->isAllowed(), 'allows ' . urldecode($u));
        }
        $this->line($ok ? 'All checks passed.' : 'Some checks FAILED.');

        return $ok ? 0 : 1;
    }

    /** @param array<string, string|true> $opts */
    private function bench(array $opts): int
    {
        $n = max(100, (int) ($opts['iterations'] ?? 2000));
        $config = $this->config->with(['mode' => 'protect', 'storage' => ['driver' => 'memory'], 'rate_limit' => ['enabled' => true, 'max' => PHP_INT_MAX], 'challenge' => ['verify_crawlers' => false], 'log' => ['enabled' => false]]);
        $ua = ['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36', 'Accept' => 'text/html', 'Accept-Language' => 'en', 'Accept-Encoding' => 'gzip'];
        $scenarios = [
            'simple GET' => Request::create('GET', '/products/42', $ua, [], [], '198.51.100.7', $config),
            'GET, 6 params' => Request::create('GET', '/search?q=red+running+shoes&page=2&sort=price_asc&size=42&color=red&utm_source=newsletter', $ua, [], ['session' => bin2hex(random_bytes(16)), '_ga' => 'GA1.2.123456789.1700000000'], '198.51.100.7', $config),
            'POST form, prose' => Request::create('POST', '/contact', $ua + ['Content-Type' => 'application/x-www-form-urlencoded'], ['name' => "Seán O'Connor", 'email' => 'sean@example.ie', 'message' => str_repeat("Hello, I'd like to ask about your opening hours (weekends?) & prices - thanks! ", 12)], [], '198.51.100.7', $config),
            'JSON API body' => Request::create('POST', '/api/orders', $ua + ['Content-Type' => 'application/json'], (string) json_encode(['items' => [['sku' => 'A-1', 'qty' => 2], ['sku' => 'B-7', 'qty' => 1]], 'note' => 'Leave at the door, please.', 'coupon' => 'WINTER24']), [], '198.51.100.7', $config),
            'SQLi attack' => Request::create('GET', '/item?id=1%27%20UNION%20SELECT%20password%20FROM%20users--', $ua, [], [], '198.51.100.7', $config),
        ];
        $tmp = sys_get_temp_dir() . '/guardian-bench-' . bin2hex(random_bytes(4));
        $engines = ['memory' => new Engine($config, new MemoryStore(), new Analyzer($config))];
        foreach (['sqlite', 'file'] as $driver) {
            if ($driver === 'sqlite' && !extension_loaded('pdo_sqlite')) {
                continue;
            }
            $c = $config->with(['storage' => ['driver' => $driver, 'path' => $tmp . '/' . $driver]]);
            $engines[$driver] = new Engine($c, StoreFactory::create($c), new Analyzer($c));
        }
        $this->line(sprintf('Iterations per scenario: %d (PHP %s, OPcache CLI %s). Time per request:', $n, PHP_VERSION, ini_get('opcache.enable_cli') ? 'on' : 'off'));
        $this->line('');
        $this->line(sprintf('%-18s', 'scenario') . implode('', array_map(static fn ($d) => sprintf('%12s', $d), array_keys($engines))));
        foreach ($scenarios as $name => $request) {
            $row = sprintf('%-18s', $name);
            $attack = $name === 'SQLi attack';
            foreach ($engines as $engine) {
                // Attacks come from a fresh address each time, otherwise the client is banned after
                // two requests and the cheap ban short-circuit is measured instead of inspection.
                $make = static fn (int $i): Request => $attack ? Request::create('GET', $request->uri, $ua, [], [], '10.' . ($i >> 16 & 255) . '.' . ($i >> 8 & 255) . '.' . ($i & 255), $config) : $request;
                for ($i = 0; $i < 50; $i++) {
                    $engine->process($make($i + 100000));
                }
                $t = hrtime(true);
                for ($i = 0; $i < $n; $i++) {
                    $engine->process($make($i));
                }
                $row .= sprintf('%9.3f ms', (hrtime(true) - $t) / $n / 1e6);
            }
            $this->line($row);
        }
        $engines = [];
        gc_collect_cycles();
        self::rrmdir($tmp);
        $this->line('');
        $this->line('Peak memory: ' . round(memory_get_peak_usage() / 1048576, 1) . ' MiB');

        return 0;
    }

    // --------------------------------------------------------------------------------------

    /**
     * Record an administrative action in the installation's audit trail.
     *
     * @param array<string, mixed> $details
     */
    private function audit(string $action, string $target, array $details = []): void
    {
        try {
            $user = getenv('USER') ?: getenv('USERNAME') ?: 'unknown';
            AuditTrail::forConfig($this->config)->record('cli:' . preg_replace('/[^A-Za-z0-9._@-]/', '', (string) $user), $action, $target, $details);
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Warning: could not write the audit trail: ' . $e->getMessage() . PHP_EOL);
        }
    }

    private function guardian(): Guardian
    {
        return Guardian::create($this->config);
    }

    /**
     * Print JSON on one line. Non-ASCII and control characters are escaped, so the output passes
     * the terminal filter unchanged; invalid UTF-8 from the event log is substituted.
     */
    private function json(mixed $data): int
    {
        return $this->line((string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));
    }

    private function line(string $text): int
    {
        fwrite($this->out, self::printable($text) . PHP_EOL);

        return 0;
    }

    /**
     * Neutralise terminal control sequences. Much of what the CLI prints (user agents, URIs, ban
     * reasons, input names) comes from attackers; an ESC or C1 sequence in it could rewrite the
     * operator's terminal, hide lines or retitle the window.
     */
    public static function printable(string $text): string
    {
        $text = preg_replace('/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', '?', $text) ?? '';
        if (preg_match('//u', $text) !== 1) {
            $text = preg_replace('/[\x80-\xFF]/', '?', $text) ?? ''; // invalid UTF-8: keep ASCII only
        }

        return $text;
    }

    /**
     * @param list<string> $argv
     * @return array{0: list<string>, 1: array<string, string|true|list<string>>}
     */
    private static function parse(array $argv): array
    {
        $args = [];
        $opts = [];
        foreach ($argv as $a) {
            if (str_starts_with($a, '--')) {
                $kv = explode('=', substr($a, 2), 2);
                $name = $kv[0];
                $value = $kv[1] ?? true;
                if ($name === 'header') {
                    $opts['header'] = array_merge((array) ($opts['header'] ?? []), [(string) $value]);
                } else {
                    $opts[$name] = $value;
                }
            } else {
                $args[] = $a;
            }
        }

        return [$args, $opts];
    }

    /**
     * @param array<string, mixed> $opts
     * @return list<string>
     */
    private static function multi(array $opts, string $name): array
    {
        return array_values(array_map('strval', (array) ($opts[$name] ?? [])));
    }

    private static function rrmdir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($dir);
    }
}
