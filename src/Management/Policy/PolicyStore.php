<?php

declare(strict_types=1);

namespace Guardian\Management\Policy;

use Guardian\Config;
use Guardian\Management\Files;
use Guardian\Storage\StorageDirectory;
use Guardian\Storage\StoreFactory;

/**
 * The managed policy of one installation, kept in its storage directory:
 *
 *     <storage>/policy/document.php   the full document (source of truth for editing)
 *     <storage>/policy/active.php     the compiled overlay every request loads
 *     <storage>/policy/history/       previous documents, for audit and rollback
 *
 * Saving validates the document twice: against the schema, and by building the configuration
 * the installation would actually run with it. A policy that would not load is never written,
 * so a policy edit cannot break an installation's configuration.
 */
final class PolicyStore
{
    public const HISTORY_KEEP = 100;

    public function __construct(private readonly string $dir)
    {
    }

    public static function forConfig(Config $config): self
    {
        $file = $config->get('management.policy_dir');

        return new self(is_string($file) && $file !== '' ? rtrim(str_replace('\\', '/', $file), '/') : StoreFactory::storagePath($config) . '/policy');
    }

    public function dir(): string
    {
        return $this->dir;
    }

    public function activeFile(): string
    {
        return $this->dir . '/active.php';
    }

    /** @return array<string, mixed> the current document (an empty one if none was saved) */
    public function document(): array
    {
        $doc = Files::readJson($this->dir . '/document.php');

        return is_array($doc) && ($doc['schema'] ?? null) === PolicyDocument::SCHEMA ? $doc + PolicyDocument::empty() : PolicyDocument::empty();
    }

    /** @return array<string, mixed>|null the compiled overlay in force, if any */
    public function active(): ?array
    {
        return self::loadCompiled($this->activeFile());
    }

    /**
     * Read a compiled overlay. Cheap enough for the request path: one small JSON file.
     *
     * @return array<string, mixed>|null
     */
    public static function loadCompiled(string $file): ?array
    {
        $data = Files::readJson($file);

        return is_array($data) && ($data['schema'] ?? null) === PolicyDocument::SCHEMA ? $data : null;
    }

    /**
     * Validate, check against the installation's configuration and save a new revision.
     *
     * @param array<mixed> $input the submitted document
     * @param Config $base the installation's configuration without any managed policy
     * @param int|null $expectedRevision optimistic concurrency: refuse if someone saved meanwhile
     * @return array<string, mixed> the saved document
     */
    public function save(array $input, Config $base, string $actor, ?int $expectedRevision = null, ?int $now = null): array
    {
        $now ??= time();
        $lock = $this->lock();
        try {
            $current = $this->document();
            if ($expectedRevision !== null && $expectedRevision !== (int) $current['revision']) {
                throw new PolicyConflictException((int) $current['revision']);
            }
            $doc = PolicyDocument::normalize($input, $actor, $now, $current);
            $compiled = PolicyCompiler::compile($doc);
            self::verify($base, $compiled, $now);
            if ((int) $current['revision'] > 0) {
                Files::writeJson($this->dir . '/history/' . sprintf('r%08d.php', (int) $current['revision']), $current);
            }
            Files::writeJson($this->dir . '/document.php', $doc);
            Files::writeJson($this->activeFile(), $compiled);
            $this->trimHistory();

            return $doc;
        } finally {
            $this->unlock($lock);
        }
    }

    /**
     * Prove that the installation would load with this overlay: every regex compiles, every
     * value passes Guardian's own configuration validation, including entries that expire later.
     *
     * @param array<string, mixed> $compiled
     */
    public static function verify(Config $base, array $compiled, int $now): void
    {
        try {
            $base->withPolicy($compiled, $now - 1, true);
        } catch (\Throwable $e) {
            throw new PolicyException(['policy' => $e->getMessage()]);
        }
    }

    /** @return list<array{revision: int, updated_at: int, updated_by: string, comment: string, hash: string}> newest first */
    public function history(): array
    {
        $out = [];
        $current = $this->document();
        if ((int) $current['revision'] > 0) {
            $out[] = self::summary($current);
        }
        $files = glob($this->dir . '/history/r*.php') ?: [];
        rsort($files);
        foreach ($files as $file) {
            $doc = Files::readJson($file);
            if (is_array($doc)) {
                $out[] = self::summary($doc + PolicyDocument::empty());
            }
        }

        return $out;
    }

    /** @return array<string, mixed>|null */
    public function revision(int $revision): ?array
    {
        $current = $this->document();
        if ((int) $current['revision'] === $revision) {
            return $current;
        }
        $doc = Files::readJson($this->dir . '/history/' . sprintf('r%08d.php', $revision));

        return is_array($doc) ? $doc + PolicyDocument::empty() : null;
    }

    /**
     * Restore an earlier revision as a new revision (history is never rewritten).
     *
     * @return array<string, mixed>
     */
    public function rollback(int $revision, Config $base, string $actor): array
    {
        $doc = $this->revision($revision);
        if ($doc === null) {
            throw new \InvalidArgumentException("Policy revision {$revision} not found");
        }
        $doc['comment'] = "Rollback to revision {$revision}";
        // Temporary entries that have lapsed since cannot be restored as they were.
        $doc = self::dropExpired($doc, time());

        return $this->save($doc, $base, $actor);
    }

    /**
     * @param array<string, mixed> $doc
     * @return array<string, mixed>
     */
    public static function dropExpired(array $doc, int $now): array
    {
        foreach ((array) ($doc['lists'] ?? []) as $name => $entries) {
            $doc['lists'][$name] = array_values(array_filter((array) $entries, static fn ($e) => !is_array($e) || ($e['expires'] ?? null) === null || (int) $e['expires'] > $now));
        }
        foreach (['exceptions', 'rules'] as $kind) {
            $doc[$kind] = array_values(array_filter((array) ($doc[$kind] ?? []), static fn ($e) => !is_array($e) || ($e['expires'] ?? null) === null || (int) $e['expires'] > $now));
        }

        return $doc;
    }

    /**
     * @param array<string, mixed> $doc
     * @return array{revision: int, updated_at: int, updated_by: string, comment: string, hash: string}
     */
    private static function summary(array $doc): array
    {
        return [
            'revision' => (int) $doc['revision'],
            'updated_at' => (int) $doc['updated_at'],
            'updated_by' => (string) $doc['updated_by'],
            'comment' => (string) $doc['comment'],
            'hash' => PolicyCompiler::hash($doc),
        ];
    }

    private function trimHistory(): void
    {
        $files = glob($this->dir . '/history/r*.php') ?: [];
        sort($files);
        foreach (array_slice($files, 0, max(0, count($files) - self::HISTORY_KEEP)) as $old) {
            @unlink($old);
        }
    }

    /** @return resource|null */
    private function lock()
    {
        StorageDirectory::prepare($this->dir);
        $fh = @fopen($this->dir . '/.lock', 'c');
        if ($fh === false) {
            return null;
        }
        flock($fh, LOCK_EX);

        return $fh;
    }

    /** @param resource|null $fh */
    private function unlock($fh): void
    {
        if (is_resource($fh)) {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }
}
