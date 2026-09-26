<?php

declare(strict_types=1);

namespace Guardian;

use Guardian\Analysis\Analyzer;
use Guardian\Challenge\ProofOfWork;
use Guardian\Decision\Action;
use Guardian\Decision\Decision;
use Guardian\Hardening\ResponseHardener;
use Guardian\Http\Request;
use Guardian\Http\Responder;
use Guardian\Http\Response;
use Guardian\Logging\EventLog;
use Guardian\Storage\StorageDirectory;
use Guardian\Storage\Store;
use Guardian\Storage\StoreFactory;

/**
 * Entry point and kernel.
 *
 * Typical use is a single line before the application runs (or via auto_prepend_file):
 *
 *     \Guardian\Guardian::protect(__DIR__ . '/guardian/config/guardian.php');
 *
 * The kernel evaluates the request, answers blocked/challenged/throttled requests itself and
 * exits, and otherwise lets the application run while it observes the response status.
 */
final class Guardian
{
    public const VERSION = '1.0.0';

    private static ?self $instance = null;

    private ?Decision $decision = null;
    private ?Request $request = null;
    private ?ProofOfWork $pow = null;

    public function __construct(
        private readonly Config $config,
        private readonly Engine $engine,
        private readonly EventLog $log,
        private readonly string $storagePath,
    ) {
    }

    public static function create(Config $config, ?Store $store = null): self
    {
        $storagePath = StoreFactory::storagePath($config);
        $store ??= StoreFactory::create($config);
        $engine = new Engine($config, $store, new Analyzer($config));

        return new self($config, $engine, EventLog::fromConfig($config, $storagePath), $storagePath);
    }

    /**
     * Protect the current request. Safe to call more than once (subsequent calls are no-ops).
     *
     * @param string|array<string, mixed>|Config|null $config path to a config file, an override array, or a Config
     */
    public static function protect(string|array|Config|null $config = null): ?self
    {
        if (self::$instance !== null) {
            return self::$instance;
        }
        if (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
            return null;
        }
        $failOpen = true;
        try {
            $cfg = match (true) {
                $config instanceof Config => $config,
                is_array($config) => new Config($config),
                default => Config::fromFile($config ?? self::defaultConfigFile()),
            };
            $failOpen = $cfg->bool('fail_open');
            if ($cfg->mode() === Config::MODE_OFF) {
                return null;
            }
            self::$instance = self::create($cfg);
            self::$instance->handleGlobals();
        } catch (\Throwable $e) {
            error_log('[guardian] internal error: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
            if (!$failOpen) {
                (new Response(503, 'Service temporarily unavailable', ['Content-Type' => 'text/plain', 'Retry-After' => '30']))->send();
                exit;
            }
        }

        return self::$instance;
    }

    public static function instance(): ?self
    {
        return self::$instance;
    }

    /** @internal for tests */
    public static function reset(): void
    {
        self::$instance = null;
    }

    public static function defaultConfigFile(): ?string
    {
        $env = getenv('GUARDIAN_CONFIG');
        if (is_string($env) && $env !== '') {
            return $env;
        }
        $file = dirname(__DIR__) . '/config/guardian.php';

        return is_file($file) ? $file : null;
    }

    private function handleGlobals(): void
    {
        $request = Request::fromGlobals($this->config);
        $response = $this->handle($request);
        if ($response !== null) {
            while (ob_get_level() > 0) {
                ob_end_clean();
            }
            $response->send();
            exit;
        }
        (new ResponseHardener($this->config))->install($request->secure);
        register_shutdown_function(function () use ($request): void {
            try {
                $status = http_response_code();
                if (is_int($status) && $status >= 400) {
                    $ban = $this->engine->observeResponse($request, $status, $this->decision);
                    if ($ban !== null) {
                        $this->log($ban, $request, ['trigger' => 'response ' . $status]);
                    }
                }
                $this->maybeCollectGarbage();
            } catch (\Throwable $e) {
                error_log('[guardian] shutdown error: ' . $e->getMessage());
            }
        });
    }

    /**
     * Evaluate a request and return the response Guardian wants to send, or null to let the
     * application handle it. Framework adapters call this directly.
     */
    public function handle(Request $request): ?Response
    {
        $this->request = $request;
        $responder = new Responder($this->config);

        // Proof-of-work solution submitted by the challenge page.
        $solution = $request->header(strtolower(Responder::SOLUTION_HEADER));
        if ($solution !== '' && $request->method === 'POST') {
            return $this->acceptSolution($request, $solution);
        }

        $cleared = $this->hasClearance($request);
        $decision = $this->engine->process($request, $cleared);
        $this->decision = $decision;

        if ($decision->action !== Action::ALLOW || ($decision->signals !== [] && $this->config->get('log.level') === 'signal')) {
            $this->log($decision, $request);
        }
        if (!$decision->action->interrupts() || !$decision->enforced) {
            return null;
        }
        $token = null;
        if ($decision->action === Action::CHALLENGE) {
            $token = $this->pow()->issue($decision->clientKey, (int) ($decision->context['difficulty'] ?? 16), $this->config->int('challenge.token_ttl'));
        }

        return $responder->forDecision($decision, $request, $token);
    }

    private function acceptSolution(Request $request, string $solution): Response
    {
        $key = $this->engine->clientKey($request->ip);
        $parts = explode('|', $solution, 2);
        $error = count($parts) === 2 ? $this->pow()->verify($parts[0], $parts[1], $key) : 'malformed';
        $headers = ['Cache-Control' => 'no-store', 'Content-Type' => 'text/plain'];
        if ($error !== null) {
            $this->engine->reportIncident($request->ip, 10, 'Invalid proof-of-work submission');
            $this->log(new Decision(Action::BLOCK, 'Invalid challenge solution: ' . $error, [], 0, 0, Engine::incident(), true, 0, $key), $request);

            return new Response(403, 'Verification failed', $headers);
        }
        $this->engine->rewardChallenge($request->ip);
        $ttl = $this->config->int('challenge.clearance_ttl');
        $cookie = $this->pow()->clearance($key, $request->userAgent(), $ttl);
        $headers['Set-Cookie'] = sprintf(
            '%s=%s; Max-Age=%d; Path=/; HttpOnly; SameSite=Lax%s',
            (string) $this->config->get('challenge.cookie'),
            $cookie,
            $ttl,
            $request->secure ? '; Secure' : '',
        );
        $this->log(Decision::allow('Proof-of-work challenge solved', clientKey: $key), $request, ['action' => 'solved']);

        return new Response(204, '', $headers);
    }

    private function hasClearance(Request $request): bool
    {
        $name = (string) $this->config->get('challenge.cookie');
        // PHP mangles dots/spaces in cookie names; the configured default contains neither.
        $value = $request->cookies[$name] ?? '';

        return is_string($value) && $value !== ''
            && $this->pow()->validClearance($value, $this->engine->clientKey($request->ip), $request->userAgent());
    }

    /** @param array<string, mixed> $extra */
    private function log(Decision $decision, Request $request, array $extra = []): void
    {
        if (!$this->config->bool('log.enabled')) {
            return;
        }
        $this->log->record($decision, $request, $this->config->mode(), $extra);
        if ($this->config->bool('log.php_error_log') && $decision->action !== Action::ALLOW) {
            error_log(sprintf('[guardian] %s%s %s %s %s: %s', $decision->action->value, $decision->enforced ? '' : ' (monitor)', $decision->incident, $request->ip, $request->method . ' ' . substr($request->uri, 0, 200), $decision->reason));
        }
    }

    private function maybeCollectGarbage(): void
    {
        $p = (float) $this->config->get('storage.gc_probability', 0.001);
        if ($p > 0 && mt_rand() / mt_getrandmax() < $p) {
            $this->engine->store()->purge(2000);
        }
    }

    public function pow(): ProofOfWork
    {
        return $this->pow ??= new ProofOfWork(self::resolveSecret($this->config, $this->storagePath));
    }

    /**
     * The configured secret, or one generated once into the storage directory.
     */
    public static function resolveSecret(Config $config, string $storagePath): string
    {
        $secret = $config->get('secret');
        if (is_string($secret) && strlen($secret) >= 16) {
            return $secret;
        }
        $file = $storagePath . '/secret.php';
        if (is_file($file)) {
            $value = include $file;
            if (is_string($value) && strlen($value) >= 32) {
                return $value;
            }
        }
        StorageDirectory::prepare($storagePath);
        $generated = bin2hex(random_bytes(32));
        $fh = @fopen($file, 'xb'); // exclusive create: concurrent first requests cannot both write
        if ($fh !== false) {
            fwrite($fh, "<?php\n// Generated by Guardian. Keep private; changing it invalidates challenge clearances.\nreturn '" . $generated . "';\n");
            fclose($fh);
            @chmod($file, 0600);

            return $generated;
        }
        $value = is_file($file) ? include $file : null;
        if (is_string($value) && strlen($value) >= 32) {
            return $value;
        }
        throw new \RuntimeException("Guardian: cannot create secret file {$file}; set 'secret' in the configuration");
    }

    // ----------------------------------------------------------------------------------------
    // Application API
    // ----------------------------------------------------------------------------------------

    /** Report a failed login so Guardian can stop credential guessing. */
    public static function reportFailedLogin(?string $ip = null): void
    {
        $g = self::$instance;
        if ($g === null) {
            return;
        }
        try {
            $ban = $g->engine->reportAuthFailure($ip ?? $g->request?->ip ?? (string) ($_SERVER['REMOTE_ADDR'] ?? ''));
            if ($ban !== null && $g->request !== null) {
                $g->log($ban, $g->request, ['trigger' => 'auth failure']);
            }
        } catch (\Throwable $e) {
            error_log('[guardian] ' . $e->getMessage());
        }
    }

    /** Report an application-level suspicious event, adding $score to the client's threat score. */
    public static function reportSuspicious(string $reason, float $score = 25.0, ?string $ip = null): void
    {
        $g = self::$instance;
        if ($g === null) {
            return;
        }
        try {
            $ban = $g->engine->reportIncident($ip ?? $g->request?->ip ?? (string) ($_SERVER['REMOTE_ADDR'] ?? ''), $score, $reason);
            if ($ban !== null && $g->request !== null) {
                $g->log($ban, $g->request, ['trigger' => 'application report']);
            }
        } catch (\Throwable $e) {
            error_log('[guardian] ' . $e->getMessage());
        }
    }

    /** The decision taken for the current request (null if Guardian did not run). */
    public static function currentDecision(): ?Decision
    {
        return self::$instance?->decision;
    }

    public function engine(): Engine
    {
        return $this->engine;
    }

    public function config(): Config
    {
        return $this->config;
    }

    public function eventLog(): EventLog
    {
        return $this->log;
    }

    public function storagePath(): string
    {
        return $this->storagePath;
    }

    public function decision(): ?Decision
    {
        return $this->decision;
    }
}
