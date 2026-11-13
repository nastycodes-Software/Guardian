<?php

declare(strict_types=1);

namespace Guardian\Cli;

use Guardian\Config;
use Guardian\Management\Events\EventReader;
use Guardian\Management\Health;
use Guardian\Management\Installation;
use Guardian\Management\Policy\PolicyCompiler;
use Guardian\Management\Policy\PolicyDocument;
use Guardian\Management\Policy\PolicyException;
use Guardian\Management\Policy\PolicyStore;

/**
 * CLI commands for managing an installation: the managed policy, the audit trail and health
 * checks. Every command that reads something offers --json, for scripts and for the Guardian
 * desktop app, which administers installations over SSH through these commands.
 */
final class ManagementCommands
{
    public const COMMANDS = [
        'policy' => 'Managed policy: policy show|set KEY VALUE|unset KEY|allow|deny|unlist|export|import FILE|validate FILE|history|rollback REV|clear|schema [--json]',
        'audit' => 'Show the installation\'s audit trail [--limit=N] [--json]; audit verify [--json] checks it for tampering',
        'health' => 'Health checks of this installation [--json]',
        'events' => 'Follow the event log as JSON: events [--cursor=FILE:OFFSET|start|end] [--limit=N]',
        'clients' => 'Tracked clients as JSON, highest threat first [--banned] [--search=TEXT] [--limit=N]',
        'config' => 'Configuration layers (defaults, profile, file, effective; secret redacted) as JSON; config validate FILE checks a configuration file',
    ];

    /** @var \Closure(string): int */
    private \Closure $line;

    /**
     * @param \Closure(string): int $line prints one line
     */
    public function __construct(private readonly ?string $configFile, \Closure $line)
    {
        $this->line = $line;
    }

    private function line(string $text = ''): int
    {
        return ($this->line)($text);
    }

    /**
     * Print JSON on one line. Every non-ASCII and control character is escaped, so the output
     * passes the terminal filter (which neutralises control characters) unchanged.
     */
    private function json(mixed $data): int
    {
        return $this->line((string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));
    }

    private function installation(): Installation
    {
        return new Installation($this->configFile);
    }

    private function actor(): string
    {
        $user = getenv('USER') ?: getenv('USERNAME') ?: 'unknown';

        return 'cli:' . preg_replace('/[^A-Za-z0-9._@-]/', '', (string) $user);
    }

    // ------------------------------------------------------------------------------------
    // policy
    // ------------------------------------------------------------------------------------

    /**
     * @param list<string> $args
     * @param array<string, mixed> $opts
     */
    public function policy(array $args, array $opts): int
    {
        $inst = $this->installation();
        $store = $inst->policies();
        $sub = array_shift($args) ?? 'show';
        $comment = is_string($opts['comment'] ?? null) ? $opts['comment'] : '';

        $edit = function (callable $change, string $defaultComment) use ($inst, $store, $comment): int {
            $doc = $change($store->document());
            $doc['comment'] = $comment !== '' ? $comment : $defaultComment;
            $saved = $inst->savePolicy($doc, $this->actor(), (int) $store->document()['revision'], 'cli');

            return $this->line("Saved revision {$saved['revision']} (" . PolicyCompiler::hash($saved) . ').');
        };

        try {
            return match ($sub) {
                'show' => $this->policyShow($inst, isset($opts['json'])),
                'export' => $this->policyExport($store, $args[0] ?? null),
                'validate' => $this->policyValidate($inst, $args[0] ?? ''),
                'import' => $edit(function (array $doc) use ($args): array {
                    $new = self::readJsonFile($args[0] ?? '');
                    $new['revision'] = $doc['revision'];
                    $new['source'] = $doc['source'];

                    return $new;
                }, 'Imported ' . basename($args[0] ?? '')),
                'set' => $edit(function (array $doc) use ($args): array {
                    [$key, $value] = [$args[0] ?? '', $args[1] ?? null];
                    if (!isset(PolicyDocument::SETTINGS[$key]) || $value === null) {
                        throw new \InvalidArgumentException('Usage: policy set KEY VALUE; keys: ' . implode(', ', array_keys(PolicyDocument::SETTINGS)));
                    }
                    $doc['settings'][$key] = self::scalar($value);

                    return $doc;
                }, 'Set ' . ($args[0] ?? '')),
                'unset' => $edit(function (array $doc) use ($args): array {
                    unset($doc['settings'][$args[0] ?? '']);

                    return $doc;
                }, 'Unset ' . ($args[0] ?? '')),
                'allow', 'deny' => $edit(function (array $doc) use ($sub, $args, $opts): array {
                    $list = self::listName($sub, $args[0] ?? '');
                    $value = $args[1] ?? '';
                    $doc['lists'][$list] = array_values(array_filter((array) ($doc['lists'][$list] ?? []), static fn ($e) => ($e['value'] ?? null) !== $value));
                    $doc['lists'][$list][] = ['value' => $value, 'comment' => is_string($opts['note'] ?? null) ? $opts['note'] : '', 'expires' => is_string($opts['expires'] ?? null) ? $opts['expires'] : null];

                    return $doc;
                }, "{$sub} " . ($args[0] ?? '') . ' ' . ($args[1] ?? '')),
                'unlist' => $edit(function (array $doc) use ($args): array {
                    $list = $args[0] ?? '';
                    $before = count((array) ($doc['lists'][$list] ?? []));
                    $doc['lists'][$list] = array_values(array_filter((array) ($doc['lists'][$list] ?? []), static fn ($e) => ($e['value'] ?? null) !== ($args[1] ?? '')));
                    if (count($doc['lists'][$list]) === $before) {
                        throw new \InvalidArgumentException('Usage: policy unlist LIST VALUE (no such entry); lists: ' . implode(', ', array_keys(PolicyDocument::LISTS)));
                    }

                    return $doc;
                }, 'Removed ' . ($args[1] ?? '') . ' from ' . ($args[0] ?? '')),
                'clear' => $edit(static fn (array $doc): array => ['revision' => $doc['revision'], 'source' => $doc['source']] + PolicyDocument::empty(), 'Cleared the managed policy'),
                'history' => $this->policyHistory($store, isset($opts['json'])),
                'schema' => $this->json(['settings' => PolicyDocument::SETTINGS, 'lists' => array_keys(PolicyDocument::LISTS)]),
                'rollback' => $this->policyRollback($inst, (int) ($args[0] ?? 0)),
                default => throw new \InvalidArgumentException('Unknown policy command. ' . self::COMMANDS['policy']),
            };
        } catch (PolicyException $e) {
            $this->line('The policy was not saved:');
            foreach ($e->errors as $field => $message) {
                $this->line("  {$field}: {$message}");
            }

            return 1;
        }
    }

    private function policyShow(Installation $inst, bool $json): int
    {
        $store = $inst->policies();
        $doc = $store->document();
        if ($json) {
            $applied = $inst->config()->policy();

            return $this->json($doc + ['applied' => $applied === null ? null : $applied['revision']]);
        }
        $active = $store->active();
        $applied = $inst->config()->policy();
        $this->line('Managed policy: ' . $store->dir());
        $this->line(sprintf('  Revision %d, %s, by %s%s', (int) $doc['revision'], (int) $doc['updated_at'] > 0 ? date('Y-m-d H:i', (int) $doc['updated_at']) : 'never saved', $doc['updated_by'] ?: '-', $doc['comment'] !== '' ? ' ("' . $doc['comment'] . '")' : ''));
        $this->line('  Source: ' . ($doc['source']['type'] ?? 'local') . (isset($doc['source']['id']) ? ' ' . $doc['source']['id'] : ''));
        $this->line('  Applied: ' . ($applied !== null ? 'yes, revision ' . $applied['revision'] : ($active === null ? 'nothing to apply' : 'NO (the overlay is disabled or invalid; see "guardian health")')));
        foreach ((array) $doc['settings'] as $k => $v) {
            $this->line(sprintf('  setting   %-34s %s', $k, json_encode($v)));
        }
        foreach ((array) $doc['lists'] as $list => $entries) {
            foreach ((array) $entries as $e) {
                $this->line(sprintf('  %-9s %-34s %s%s', $list, $e['value'], $e['comment'] ?? '', isset($e['expires']) ? ' (until ' . date('Y-m-d H:i', (int) $e['expires']) . ')' : ''));
            }
        }
        foreach (['exceptions' => 'exception', 'rules' => 'rule'] as $kind => $label) {
            foreach ((array) $doc[$kind] as $e) {
                $this->line(sprintf('  %-9s %-34s %s%s', $label, $e['id'] ?? '', ($e['enabled'] ?? true) ? '' : '[disabled] ', $e['comment'] ?? ($e['message'] ?? '')));
            }
        }
        foreach ((array) $doc['weights'] as $glob => $w) {
            $this->line(sprintf('  weight    %-34s x%s', $glob, $w));
        }

        return 0;
    }

    private function policyExport(PolicyStore $store, ?string $file): int
    {
        if ($file === null || $file === '-') {
            return $this->json($store->document());
        }
        $json = (string) json_encode($store->document(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        if (file_put_contents($file, $json) === false) {
            throw new \RuntimeException("Cannot write {$file}");
        }

        return $this->line("Wrote {$file}.");
    }

    private function policyValidate(Installation $inst, string $file): int
    {
        $doc = PolicyDocument::normalize(self::readJsonFile($file), $this->actor(), time(), null);
        PolicyStore::verify($inst->baseConfig(), PolicyCompiler::compile($doc), time());

        return $this->line("{$file} is valid and loads on this installation.");
    }

    private function policyHistory(PolicyStore $store, bool $json = false): int
    {
        $history = $store->history();
        if ($json) {
            return $this->json($history);
        }
        if ($history === []) {
            return $this->line('No earlier revisions.');
        }
        foreach ($history as $h) {
            $this->line(sprintf('  %5d  %s  %-24s %s', $h['revision'], date('Y-m-d H:i', (int) $h['updated_at']), $h['updated_by'], $h['comment']));
        }

        return 0;
    }

    private function policyRollback(Installation $inst, int $revision): int
    {
        if ($revision < 1) {
            throw new \InvalidArgumentException('Usage: policy rollback REVISION (see policy history)');
        }
        $saved = $inst->rollbackPolicy($revision, $this->actor());

        return $this->line("Restored revision {$revision} as revision {$saved['revision']}.");
    }

    private static function listName(string $kind, string $type): string
    {
        $type = ['ip' => 'ips', 'ips' => 'ips', 'path' => 'paths', 'paths' => 'paths', 'ua' => 'user_agents', 'user_agent' => 'user_agents', 'user_agents' => 'user_agents'][$type] ?? null;
        if ($type === null) {
            throw new \InvalidArgumentException("Usage: policy {$kind} ip|path|ua VALUE [--expires=7d] [--note=TEXT]");
        }

        return "{$kind}.{$type}";
    }

    private static function scalar(string $value): mixed
    {
        return match (true) {
            $value === 'true' => true,
            $value === 'false' => false,
            $value === 'null' => null,
            is_numeric($value) => str_contains($value, '.') ? (float) $value : (int) $value,
            default => $value,
        };
    }

    /** @return array<string, mixed> */
    private static function readJsonFile(string $file): array
    {
        if ($file === '' || !is_file($file)) {
            throw new \InvalidArgumentException('Give the path of a policy JSON file (see policy export)');
        }
        $data = json_decode((string) file_get_contents($file), true);
        if (!is_array($data)) {
            throw new \InvalidArgumentException("{$file} is not a JSON object");
        }

        return $data;
    }

    // ------------------------------------------------------------------------------------
    // audit, health
    // ------------------------------------------------------------------------------------

    /**
     * @param list<string> $args
     * @param array<string, mixed> $opts
     */
    public function audit(array $args, array $opts): int
    {
        $trail = $this->installation()->audit();
        if (($args[0] ?? '') === 'verify') {
            $result = $trail->verify();
            if (isset($opts['json'])) {
                $this->json($result);

                return $result['ok'] ? 0 : 2;
            }
            $this->line($result['ok'] ? "Audit trail intact ({$result['entries']} entries)." : "Audit trail TAMPERED at entry {$result['broken_at']}: {$result['reason']}");

            return $result['ok'] ? 0 : 2;
        }
        $limit = max(1, (int) ($opts['limit'] ?? 50));
        $entries = [];
        foreach ($trail->read(0) as $e) {
            $entries[] = $e;
            if (count($entries) > 2 * $limit) {
                $entries = array_slice($entries, -$limit);
            }
        }
        if (isset($opts['json'])) {
            return $this->json(array_values(array_slice($entries, -$limit)));
        }
        foreach (array_slice($entries, -$limit) as $e) {
            $this->line(sprintf('%6d  %s  %-20s %-20s %s %s', $e['seq'], date('Y-m-d H:i:s', (int) $e['time']), $e['actor'], $e['action'], $e['target'], $e['details'] === [] ? '' : json_encode($e['details'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)));
        }

        return $entries === [] ? $this->line('The audit trail is empty.') : 0;
    }

    /** @param array<string, mixed> $opts */
    public function health(array $opts): int
    {
        $health = Health::collect($this->installation());
        if (isset($opts['json'])) {
            return $this->json($health);
        }
        $this->line(sprintf('Guardian %s (%s) on %s, PHP %s: %s', $health['version'], $health['edition'], $health['hostname'], $health['php'], strtoupper((string) $health['status'])));
        foreach ($health['checks'] as $check) {
            $this->line(sprintf('  [%-4s] %-12s %s', strtoupper($check['status']), $check['id'], $check['message']));
        }

        return $health['status'] === Health::FAIL ? 2 : 0;
    }

    // ------------------------------------------------------------------------------------
    // events, clients, config
    // ------------------------------------------------------------------------------------

    /** @param array<string, mixed> $opts */
    public function events(array $opts): int
    {
        $reader = new EventReader($this->installation()->eventDir());
        $cursor = is_string($opts['cursor'] ?? null) ? $opts['cursor'] : '';
        if ($cursor === 'end') {
            $end = $reader->end();

            return $this->json(['events' => [], 'cursor' => self::cursor($end), 'more' => false]);
        }
        $position = null;
        if ($cursor !== '' && $cursor !== 'start') {
            if (preg_match('/^(guardian-[A-Za-z0-9._-]+\.log\.php):(\d{1,15})$/', $cursor, $m) !== 1) {
                throw new \InvalidArgumentException('Usage: events [--cursor=FILE:OFFSET|start|end] [--limit=N]');
            }
            $position = ['file' => $m[1], 'offset' => (int) $m[2]];
        }
        $result = $reader->read($position, min(1000, max(1, (int) ($opts['limit'] ?? 500))));

        return $this->json(['events' => $result['events'], 'cursor' => self::cursor($result['cursor']), 'more' => $result['more']]);
    }

    /** @param array{file: string, offset: int} $position */
    private static function cursor(array $position): string
    {
        return $position['file'] === '' ? 'start' : $position['file'] . ':' . $position['offset'];
    }

    /** @param array<string, mixed> $opts */
    public function clients(array $opts): int
    {
        $search = is_string($opts['search'] ?? null) ? $opts['search'] : null;

        return $this->json($this->installation()->clients(isset($opts['banned']), min(5000, max(1, (int) ($opts['limit'] ?? 500))), $search));
    }

    /**
     * @param list<string> $args
     */
    public function config(array $args): int
    {
        if (($args[0] ?? '') === 'validate') {
            $file = $args[1] ?? '';
            if ($file === '' || !is_file($file)) {
                throw new \InvalidArgumentException('Usage: config validate FILE');
            }
            // Loading validates every setting; the managed policy is checked against it too.
            $config = Config::fromFile($file, false);
            $policy = $this->installation()->policies()->active();
            if ($policy !== null) {
                $config->withPolicy($policy, null, true);
            }

            return $this->line("{$file} is valid" . ($policy !== null ? ' and the managed policy loads with it.' : '.'));
        }

        return $this->json(['config_file' => $this->installation()->configFile()] + $this->installation()->configLayers());
    }
}
