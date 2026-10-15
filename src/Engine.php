<?php

declare(strict_types=1);

namespace Guardian;

use Guardian\Analysis\Analysis;
use Guardian\Analysis\Analyzer;
use Guardian\Behavior\ClientTracker;
use Guardian\Challenge\CrawlerVerifier;
use Guardian\Decision\Action;
use Guardian\Decision\Decision;
use Guardian\Detection\Signal;
use Guardian\Http\IpUtils;
use Guardian\Http\Request;
use Guardian\Storage\Store;

/**
 * The decision core. Framework-agnostic and free of side effects other than the state store,
 * so it is fully unit-testable: give it a Request, get a Decision.
 */
final class Engine
{
    private ClientTracker $tracker;
    /** @var callable(): float */
    private $clock;
    private ?Analysis $lastAnalysis = null;

    public function __construct(
        private readonly Config $config,
        private readonly Store $store,
        private readonly Analyzer $analyzer,
        ?callable $clock = null,
        private ?CrawlerVerifier $crawlers = null,
    ) {
        $this->tracker = new ClientTracker($config);
        $this->clock = $clock ?? static fn (): float => microtime(true);
        $this->crawlers ??= new CrawlerVerifier($store);
    }

    public function config(): Config
    {
        return $this->config;
    }

    public function store(): Store
    {
        return $this->store;
    }

    public function analyzer(): Analyzer
    {
        return $this->analyzer;
    }

    public function lastAnalysis(): ?Analysis
    {
        return $this->lastAnalysis;
    }

    public function clientKey(string $ip): string
    {
        return IpUtils::clientKey($ip, (int) $this->config->get('ipv6_prefix', 64));
    }

    /**
     * Evaluate a request. $cleared = the client presented a valid proof-of-work clearance.
     */
    public function process(Request $request, bool $cleared = false): Decision
    {
        $this->lastAnalysis = null;
        $mode = $this->config->mode();
        if ($mode === Config::MODE_OFF) {
            return Decision::allow('disabled');
        }
        $enforce = $mode === Config::MODE_PROTECT;
        $now = ($this->clock)();
        $key = $this->clientKey($request->ip);

        // 1. Static policy
        if (IpUtils::inRanges($request->ip, $this->config->list('allow.ips'))
            || $this->matchesPath($this->config->list('allow.paths'), $request, true)
            || $this->matchesAny($this->config->list('allow.user_agents'), $request->userAgent())) {
            return Decision::allow('allowlisted', clientKey: $key);
        }
        if (IpUtils::inRanges($request->ip, $this->config->list('deny.ips'))) {
            return $this->finish(new Decision(Action::BLOCK, 'Client address is on the deny list', [new Signal('policy.deny_ip', 'policy', 100, 'Denied IP address', 'client', $request->ip)], 100, 0, self::incident(), true, 0, $key), $enforce);
        }
        if ($this->matchesPath($this->config->list('deny.paths'), $request)) {
            return $this->finish(new Decision(Action::BLOCK, 'Path is on the deny list', [new Signal('policy.deny_path', 'policy', 100, 'Denied path', 'path', Signal::excerpt($request->path))], 100, 0, self::incident(), true, 0, $key), $enforce);
        }
        if ($this->matchesAny($this->config->list('deny.user_agents'), $request->userAgent())) {
            return $this->finish(new Decision(Action::BLOCK, 'User-Agent is on the deny list', [new Signal('policy.deny_user_agent', 'policy', 100, 'Denied User-Agent', 'header:user-agent', Signal::excerpt($request->userAgent()))], 100, 0, self::incident(), true, 0, $key), $enforce);
        }

        // 2. Active ban: cheapest possible path, no inspection.
        $existing = $this->store->get('c:' . $key);
        if ($existing !== null && ClientTracker::isBanned($existing, $now) && $enforce) {
            $retry = (int) ceil((float) $existing['ban'] - $now);

            return $this->finish(new Decision(Action::BAN, 'Client is temporarily banned: ' . ($existing['banReason'] ?? 'threat score exceeded'), [], 0, (float) ($existing['rep'] ?? 0), self::incident(), true, $retry, $key, ['ban_until' => (int) $existing['ban'], 'strikes' => (int) ($existing['strikes'] ?? 0)]), $enforce);
        }

        // 3. Inspection
        $analysis = $this->analyzer->analyze($request);
        $this->lastAnalysis = $analysis;
        $signals = $analysis->signals;
        $requestScore = $analysis->score;

        // 4. Behaviour (one atomic state update)
        $throttle = null;
        $behaviour = [];
        $banFor = 0;
        $isLogin = $request->method === 'POST' && $this->matchesPath($this->config->list('rate_limit.login.paths'), $request);
        $state = $this->store->update('c:' . $key, function (?array $s) use ($request, $signals, $requestScore, $now, $isLogin, &$throttle, &$behaviour, &$banFor): array {
            $s = $this->tracker->fresh($s, $now);
            $behaviour = $this->tracker->record($s, $signals, $requestScore, $now);
            if ($this->config->bool('rate_limit.enabled')) {
                $window = $this->config->int('rate_limit.window');
                $count = ClientTracker::hit($s, 'rw', $now, $window);
                if ($count > $this->config->int('rate_limit.max')) {
                    $this->tracker->addThreat($s, (float) $this->config->get('rate_limit.penalty', 5));
                    $throttle = ['kind' => 'requests', 'count' => (int) $count, 'window' => $window];
                }
                if ($isLogin) {
                    $lw = $this->config->int('rate_limit.login.window');
                    $lc = ClientTracker::hit($s, 'lw', $now, $lw);
                    if ($lc > $this->config->int('rate_limit.login.max')) {
                        $this->tracker->addThreat($s, (float) $this->config->get('rate_limit.login.penalty', 10));
                        $throttle = ['kind' => 'login attempts', 'count' => (int) $lc, 'window' => $lw];
                    }
                }
            }
            $s['ip'] = $request->ip;
            $s['ua'] = substr($request->userAgent(), 0, 160);
            $top = $signals[0] ?? $behaviour[0] ?? null;
            $banFor = $this->tracker->maybeBan($s, $now, $top !== null ? $top->message : ($throttle !== null ? 'excessive ' . $throttle['kind'] : 'threat score exceeded'));
            if ($requestScore >= (float) $this->config->get('thresholds.block')) {
                $s['blocked'] = (int) ($s['blocked'] ?? 0) + 1;
            }

            return $s;
        }, fn (array $s): int => $this->tracker->ttl($s, $now));
        $clientScore = (float) ($state['rep'] ?? 0);
        $signals = array_merge($signals, $behaviour);

        // 5. Decide
        $blockAt = (float) $this->config->get('thresholds.block');
        if ($banFor > 0) {
            return $this->finish(new Decision(Action::BAN, 'Threat score ' . round($clientScore) . ' exceeded the ban threshold; banned for ' . self::duration($banFor), $signals, $requestScore, $clientScore, self::incident(), true, $banFor, $key, ['strikes' => (int) ($state['strikes'] ?? 0)]), $enforce);
        }
        if ($requestScore >= $blockAt) {
            $top = $signals[0];

            return $this->finish(new Decision(Action::BLOCK, $top->message, $signals, $requestScore, $clientScore, self::incident(), true, 0, $key), $enforce);
        }
        if ($throttle !== null) {
            $retry = max(1, (int) ceil($throttle['window'] - fmod($now, $throttle['window'])));

            return $this->finish(new Decision(Action::THROTTLE, "Rate limit exceeded: {$throttle['count']} {$throttle['kind']} in {$throttle['window']}s", $signals, $requestScore, $clientScore, self::incident(), true, $retry, $key, $throttle), $enforce);
        }
        if ($clientScore >= (float) $this->config->get('thresholds.challenge')
            && $this->config->bool('challenge.enabled') && !$cleared && $request->isNavigation()) {
            $crawler = $this->config->bool('challenge.verify_crawlers') ? $this->crawlers?->verify($request->ip, $request->userAgent()) : null;
            if ($crawler === true) {
                return Decision::allow('verified search engine crawler', $signals, $requestScore, $clientScore, $key);
            }
            if ($crawler === false) {
                $signals[] = new Signal('bot.fake_crawler', 'bot', 40, 'Claims to be a search engine crawler but DNS verification failed', 'header:user-agent', Signal::excerpt($request->userAgent(), 0, 80));
            }

            return $this->finish(new Decision(Action::CHALLENGE, 'Client threat score ' . round($clientScore) . ' requires a proof-of-work challenge', $signals, $requestScore, $clientScore, self::incident(), true, 0, $key, ['difficulty' => $this->difficulty($clientScore)]), $enforce);
        }

        return Decision::allow($signals === [] ? 'clean' : 'below thresholds', $signals, $requestScore, $clientScore, $key);
    }

    /**
     * Learn from the response the application produced (called after the request finished).
     * Only error statuses touch the store, so successful traffic costs nothing here.
     */
    public function observeResponse(Request $request, int $status, ?Decision $decision = null): ?Decision
    {
        if ($this->config->mode() === Config::MODE_OFF || $status < 400) {
            return null;
        }
        $isNotFound = $status === 404 || $status === 410;
        $isAuth = ($status === 401 || $status === 403) && $request->method === 'POST'
            && $this->matchesPath($this->config->list('rate_limit.login.paths'), $request);
        $isError = $status >= 500 && $decision !== null && $decision->signals !== [] && $this->hasAttack($decision->signals);
        if (!$isNotFound && !$isAuth && !$isError) {
            return null;
        }
        $now = ($this->clock)();
        $key = $this->clientKey($request->ip);
        $result = null;
        $this->store->update('c:' . $key, function (?array $s) use ($isNotFound, $isAuth, $isError, $now, $key, &$result): array {
            $s = $this->tracker->fresh($s, $now);
            $reason = null;
            if ($isNotFound) {
                $s['nf'] = (float) ($s['nf'] ?? 0) + 1;
                if ($s['nf'] > (float) $this->config->get('behavior.not_found_threshold', 20)) {
                    $this->tracker->addThreat($s, (float) $this->config->get('behavior.not_found_penalty', 8));
                    $reason = 'Excessive 404 responses (content enumeration)';
                }
            }
            if ($isAuth) {
                $reason = $this->authFailure($s);
            }
            if ($isError) {
                $this->tracker->addThreat($s, (float) $this->config->get('behavior.error_penalty', 10));
                $reason = 'Attack payload caused a server error';
            }
            if ($reason !== null) {
                $ban = $this->tracker->maybeBan($s, $now, $reason);
                if ($ban > 0) {
                    $result = new Decision(Action::BAN, $reason . '; banned for ' . self::duration($ban), [], 0, (float) $s['rep'], self::incident(), $this->config->mode() === Config::MODE_PROTECT, $ban, $key);
                }
            }

            return $s;
        }, fn (array $s): int => $this->tracker->ttl($s, $now));

        return $result;
    }

    /**
     * Application-reported failed authentication (wrong password, invalid TOTP, ...).
     */
    public function reportAuthFailure(string $ip): ?Decision
    {
        return $this->report($ip, function (array &$s): ?string {
            return $this->authFailure($s);
        });
    }

    /**
     * Application-reported suspicious event (CSRF failure, honeypot field filled, ...).
     */
    public function reportIncident(string $ip, float $score, string $reason): ?Decision
    {
        return $this->report($ip, function (array &$s) use ($score, $reason): string {
            $this->tracker->addThreat($s, max(0.0, $score));

            return $reason;
        });
    }

    /** @param callable(array<string, mixed>&): ?string $mutate */
    private function report(string $ip, callable $mutate): ?Decision
    {
        $now = ($this->clock)();
        $key = $this->clientKey($ip);
        $result = null;
        $this->store->update('c:' . $key, function (?array $s) use ($mutate, $now, $key, &$result): array {
            $s = $this->tracker->fresh($s, $now);
            $reason = $mutate($s);
            if ($reason !== null) {
                $ban = $this->tracker->maybeBan($s, $now, $reason);
                if ($ban > 0) {
                    $result = new Decision(Action::BAN, $reason . '; banned for ' . self::duration($ban), [], 0, (float) $s['rep'], self::incident(), $this->config->mode() === Config::MODE_PROTECT, $ban, $key);
                }
            }

            return $s;
        }, fn (array $s): int => $this->tracker->ttl($s, $now));

        return $result;
    }

    /** @param array<string, mixed> $s */
    private function authFailure(array &$s): ?string
    {
        $s['af'] = (float) ($s['af'] ?? 0) + 1;
        if ($s['af'] > (float) $this->config->get('behavior.auth_failure_threshold', 5)) {
            $this->tracker->addThreat($s, (float) $this->config->get('behavior.auth_failure_penalty', 15));

            return 'Repeated authentication failures (credential guessing)';
        }

        return null;
    }

    public function ban(string $ip, int $seconds, string $reason = 'manual ban'): void
    {
        $now = ($this->clock)();
        $this->store->update('c:' . $this->clientKey($ip), function (?array $s) use ($now, $seconds, $reason, $ip): array {
            $s = $this->tracker->fresh($s, $now);
            $s['ban'] = $now + $seconds;
            $s['banReason'] = $reason;
            $s['lastBan'] = $now;
            $s['ip'] ??= $ip;

            return $s;
        }, $seconds + 3600);
    }

    public function unban(string $ipOrKey): bool
    {
        $key = str_contains($ipOrKey, '/') ? $ipOrKey : $this->clientKey($ipOrKey);
        $found = false;
        $this->store->update('c:' . $key, function (?array $s) use (&$found): ?array {
            if ($s === null) {
                return null;
            }
            $found = true;
            $s['ban'] = 0.0;
            $s['rep'] = 0.0;
            $s['strikes'] = 0;

            return $s;
        }, 3600);

        return $found;
    }

    /** @return array<string, mixed>|null */
    public function clientState(string $ip): ?array
    {
        $key = str_contains($ip, '/') ? $ip : $this->clientKey($ip);
        $s = $this->store->get('c:' . $key);
        if ($s !== null) {
            $this->tracker->decay($s, ($this->clock)());
        }

        return $s;
    }

    /**
     * Mark a solved challenge as spent. Returns false if it was spent before: replaying one
     * solution must neither mint further clearances nor halve the threat score again.
     */
    public function consumeChallenge(string $id, int $ttl): bool
    {
        $fresh = false;
        $this->store->update('pow:' . $id, static function (?array $s) use (&$fresh): array {
            $fresh = $s === null;

            return ['spent' => true];
        }, max(1, $ttl));

        return $fresh;
    }

    /** Reward a solved challenge: halve the client's threat score. */
    public function rewardChallenge(string $ip): void
    {
        $now = ($this->clock)();
        $this->store->update('c:' . $this->clientKey($ip), function (?array $s) use ($now): array {
            $s = $this->tracker->fresh($s, $now);
            $s['rep'] = (float) $s['rep'] / 2;
            $s['solved'] = (int) ($s['solved'] ?? 0) + 1;

            return $s;
        }, fn (array $s): int => $this->tracker->ttl($s, $now));
    }

    public function difficulty(float $clientScore): int
    {
        $base = $this->config->int('challenge.difficulty');
        $max = max($base, $this->config->int('challenge.max_difficulty'));
        $threshold = max(1.0, (float) $this->config->get('thresholds.challenge'));
        // One extra bit (2x work) per additional threshold's worth of threat.
        $extra = (int) floor(max(0.0, $clientScore - $threshold) / $threshold);

        return min($max, $base + $extra);
    }

    private function finish(Decision $decision, bool $enforce): Decision
    {
        return $enforce ? $decision : $decision->withEnforced(false);
    }

    /** @param list<Signal> $signals */
    private function hasAttack(array $signals): bool
    {
        foreach ($signals as $s) {
            if ($s->isAttack()) {
                return true;
            }
        }

        return false;
    }

    /**
     * Path lists: restrictions match either spelling of the path, relaxations ($all) need both.
     *
     * @param list<mixed> $patterns
     */
    private function matchesPath(array $patterns, Request $request, bool $all = false): bool
    {
        foreach ($patterns as $p) {
            if ($request->pathMatches((string) $p, $all)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<mixed> $patterns */
    private function matchesAny(array $patterns, string $subject): bool
    {
        foreach ($patterns as $p) {
            if (@preg_match((string) $p, $subject) === 1) {
                return true;
            }
        }

        return false;
    }

    public static function incident(): string
    {
        return bin2hex(random_bytes(6));
    }

    public static function duration(int $seconds): string
    {
        return match (true) {
            $seconds >= 86400 && $seconds % 86400 === 0 => ($seconds / 86400) . 'd',
            $seconds >= 3600 => round($seconds / 3600, 1) . 'h',
            $seconds >= 60 => round($seconds / 60) . 'min',
            default => $seconds . 's',
        };
    }
}
