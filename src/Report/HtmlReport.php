<?php

declare(strict_types=1);

namespace Guardian\Report;

/**
 * The event log as one self-contained HTML page, in the nasty.codes corporate design.
 *
 * The page makes no external requests, sets no cookies and carries a Content-Security-Policy
 * that allows nothing but its own inline style and script. The log is full of attacker input
 * (URIs, user agents, evidence excerpts), so every logged value is escaped; the policy is the
 * second line of defence should that ever fail.
 */
final class HtmlReport
{
    /** Ordered from most to least severe. */
    private const ACTIONS = ['ban', 'block', 'challenge', 'throttle', 'allow'];

    private const ACTION_LABELS = ['ban' => 'Ban', 'block' => 'Block', 'challenge' => 'Challenge', 'throttle' => 'Throttle', 'allow' => 'Allow'];

    private const CATEGORY_LABELS = [
        'sqli' => 'SQL-Injection', 'xss' => 'Cross-Site-Scripting', 'traversal' => 'Pfad-Traversal',
        'command' => 'Befehlsinjektion', 'code' => 'Code-Injektion', 'ssrf' => 'SSRF', 'xxe' => 'XXE',
        'crlf' => 'Header-Injektion', 'nosql' => 'NoSQL-Injektion', 'upload' => 'Gefährliche Uploads',
        'recon' => 'Erkundung', 'bot' => 'Bots', 'rate' => 'Rate-Limit', 'protocol' => 'Protokoll',
        'evasion' => 'Verschleierung', 'auth' => 'Login-Versuche', 'policy' => 'Regeln',
    ];

    /** Most recent events listed individually; the statistics always cover all of them. */
    public const MAX_LISTED = 500;

    /**
     * @param list<array<string, mixed>> $events log entries of the period, oldest first
     * @param list<array{client: string, remaining: int, strikes: int, reason: string}> $bans active bans
     */
    public function __construct(
        private readonly array $events,
        private readonly array $bans,
        private readonly string $site,
        private readonly string $mode,
        private readonly int $days,
        private readonly int $now,
        private readonly string $version,
    ) {
    }

    public function render(): string
    {
        $byAction = array_fill_keys(self::ACTIONS, 0);
        $clients = $signals = $categories = $paths = [];
        foreach ($this->events as $e) {
            $action = self::action($e);
            $byAction[$action]++;
            $ip = (string) ($e['ip'] ?? '');
            $time = (int) strtotime((string) ($e['time'] ?? ''));
            $attack = $action === 'ban' || $action === 'block';

            $c = $clients[$ip] ?? ['n' => 0, 'attacks' => 0, 'worst' => 'allow', 'cats' => [], 'last' => 0];
            $c['n']++;
            $c['attacks'] += $attack ? 1 : 0;
            if (array_search($action, self::ACTIONS, true) < array_search($c['worst'], self::ACTIONS, true)) {
                $c['worst'] = $action;
            }
            $c['last'] = max($c['last'], $time);

            $seen = [];
            foreach (self::signals($e) as $s) {
                $id = (string) ($s['id'] ?? '');
                $cat = (string) ($s['category'] ?? strstr($id, '.', true) ?: $id);
                $signals[$id] ??= ['n' => 0, 'cat' => $cat, 'message' => (string) ($s['message'] ?? '')];
                $signals[$id]['n']++;
                if (!isset($seen[$cat])) {
                    $categories[$cat] = ($categories[$cat] ?? 0) + 1;
                    $seen[$cat] = true;
                }
                $c['cats'][$cat] = true;
            }
            $clients[$ip] = $c;

            $path = (string) (parse_url((string) ($e['uri'] ?? '/'), PHP_URL_PATH) ?? '/');
            $p = $paths[$path] ?? ['n' => 0, 'attacks' => 0];
            $p['n']++;
            $p['attacks'] += $attack ? 1 : 0;
            $paths[$path] = $p;
        }

        $attacks = $byAction['ban'] + $byAction['block'];
        $period = $this->days === 1 ? 'in den letzten 24 Stunden' : "in den letzten {$this->days} Tagen";
        $protect = $this->mode === 'protect';
        if ($attacks === 0) {
            $headline = 'Keine Angriffe.';
        } else {
            $headline = self::num($attacks) . ($attacks === 1 ? ' Angriff ' : ' Angriffe ') . ($protect ? 'abgewehrt.' : 'erkannt.');
        }
        $subline = self::num(count($clients)) . (count($clients) === 1 ? ' Client ' : ' Clients ') . $period . '.';

        uasort($clients, static fn ($a, $b) => [$b['attacks'], $b['n']] <=> [$a['attacks'], $a['n']]);
        uasort($signals, static fn ($a, $b) => $b['n'] <=> $a['n']);
        arsort($categories);
        uasort($paths, static fn ($a, $b) => [$b['attacks'], $b['n']] <=> [$a['attacks'], $a['n']]);
        $banned = array_fill_keys(array_map(static fn ($b) => $b['client'], $this->bans), true);

        $h = self::e(...);
        $generated = date('d.m.Y H:i', $this->now);
        $out = '<!doctype html><html lang="de"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\'">'
            . '<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex">'
            . '<title>Guardian · ' . $h($this->site) . '</title><style>' . self::CSS . '</style></head><body>';

        // Header
        $out .= '<header class="bar"><div class="wrap bar-in">'
            . '<a class="mark" href="#top" aria-label="Guardian"><span class="mark-a">guardian</span><span class="mark-b">.report</span></a>'
            . '<div class="bar-r"><span class="pill pill-line"><span class="dot ' . ($protect ? 'dot-ok' : 'dot-warn') . '"></span>' . ($protect ? 'Protect' : 'Monitor') . '</span>'
            . '<button class="pill pill-line" id="theme" type="button" aria-label="Hell oder dunkel">Ansicht</button></div>'
            . '</div></header><main id="top" class="wrap">';

        // Hero
        $out .= '<section class="hero"><div class="eyebrow"><span>Sicherheitsbericht · ' . $h($this->site) . ' · ' . $h($period) . '</span><span class="eyebrow-r">Stand ' . $generated . '</span></div>'
            . '<h1><span class="h1-a">' . $h($headline) . '</span><span class="h1-b">' . $h($subline) . '</span></h1>';
        if (!$protect) {
            $out .= '<p class="note">Monitor-Modus: Guardian protokolliert nur, was es tun würde, und greift nicht ein. Alle Blocks und Bans in diesem Bericht wurden nicht durchgesetzt.</p>';
        }
        $out .= '</section>';

        // Figures
        $tiles = [
            ['Ereignisse', $this->totalLabel(), 'insgesamt protokolliert'],
            ['Blockiert', self::num($byAction['block']), 'einzelne Angriffe'],
            ['Bans', self::num($byAction['ban']), 'Sperren verhängt'],
            ['Challenges', self::num($byAction['challenge']), 'Rechenaufgabe gestellt'],
            ['Throttles', self::num($byAction['throttle']), 'zu viele Anfragen'],
            ['Aktive Bans', self::num(count($this->bans)), 'gerade gesperrt'],
        ];
        $out .= '<section class="tiles">';
        foreach ($tiles as [$label, $value, $hint]) {
            $out .= '<div class="tile"><div class="label">' . $h($label) . '</div><div class="fig">' . $value . '</div><div class="hint">' . $h($hint) . '</div></div>';
        }
        $out .= '</section>';

        // Timeline
        $out .= '<section class="card"><div class="card-h"><h2>Verlauf</h2><div class="legend">';
        foreach (self::ACTIONS as $a) {
            $out .= '<span><i class="sw sw-' . $a . '"></i>' . self::ACTION_LABELS[$a] . '</span>';
        }
        $out .= '</div></div>' . $this->timeline() . '</section>';

        // Bans + categories
        $out .= '<div class="grid2"><section class="card"><div class="card-h"><h2>Aktive Bans</h2><span class="count">' . count($this->bans) . '</span></div>';
        if ($this->bans === []) {
            $out .= '<p class="empty">Gerade ist niemand gesperrt.</p>';
        } else {
            $out .= '<table><thead><tr><th>Client</th><th>Noch</th><th class="r">Strikes</th></tr></thead><tbody>';
            foreach ($this->bans as $b) {
                $out .= '<tr><td><a href="#events" class="ip" data-ip="' . $h($b['client']) . '">' . $h($b['client']) . '</a><div class="sub">' . $h($b['reason']) . '</div></td>'
                    . '<td class="mono">' . $h(self::duration($b['remaining'])) . '</td><td class="r mono">' . $b['strikes'] . '</td></tr>';
            }
            $out .= '</tbody></table>';
        }
        $out .= '</section><section class="card"><div class="card-h"><h2>Angriffsarten</h2></div>' . $this->bars(array_map(
            static fn ($n, $cat) => [self::CATEGORY_LABELS[$cat] ?? $cat, $n, $cat],
            array_values($categories),
            array_keys($categories),
        ), 'Keine Signale im Zeitraum.') . '</section></div>';

        // Clients + signals
        $out .= '<div class="grid2"><section class="card"><div class="card-h"><h2>Auffälligste Clients</h2></div>';
        if ($clients === []) {
            $out .= '<p class="empty">Keine Ereignisse im Zeitraum.</p>';
        } else {
            $out .= '<table><thead><tr><th>Client</th><th>Schwerste Aktion</th><th class="r">Angriffe</th><th class="r">Gesamt</th></tr></thead><tbody>';
            foreach (array_slice($clients, 0, 15, true) as $ip => $c) {
                $cats = implode(', ', array_map(static fn ($k) => self::CATEGORY_LABELS[$k] ?? $k, array_keys($c['cats'])));
                $out .= '<tr><td><a href="#events" class="ip" data-ip="' . $h((string) $ip) . '">' . $h((string) $ip) . '</a>'
                    . (isset($banned[(string) $ip]) ? ' <span class="tag tag-ban">gesperrt</span>' : '')
                    . '<div class="sub">' . $h($cats !== '' ? $cats : 'ohne Signal') . ' · zuletzt ' . $h(date('d.m. H:i', $c['last'])) . '</div></td>'
                    . '<td>' . self::actionTag($c['worst'], true) . '</td><td class="r mono">' . self::num($c['attacks']) . '</td><td class="r mono">' . self::num($c['n']) . '</td></tr>';
            }
            $out .= '</tbody></table>';
        }
        $out .= '</section><section class="card"><div class="card-h"><h2>Häufigste Signale</h2></div>' . $this->bars(array_map(
            static fn ($s, $id) => [(string) $id, $s['n'], $s['cat'], $s['message']],
            array_values(array_slice($signals, 0, 12, true)),
            array_keys(array_slice($signals, 0, 12, true)),
        ), 'Keine Signale im Zeitraum.', true) . '</section></div>';

        // Paths
        $out .= '<section class="card"><div class="card-h"><h2>Meistangegriffene Pfade</h2></div>';
        $paths = array_filter($paths, static fn ($p) => $p['attacks'] > 0);
        if ($paths === []) {
            $out .= '<p class="empty">Kein Pfad wurde angegriffen.</p>';
        } else {
            $out .= '<table><thead><tr><th>Pfad</th><th class="r">Angriffe</th><th class="r">Gesamt</th></tr></thead><tbody>';
            foreach (array_slice($paths, 0, 15, true) as $path => $p) {
                $out .= '<tr><td class="mono path" title="' . $h((string) $path) . '">' . $h((string) $path) . '</td><td class="r mono">' . self::num($p['attacks']) . '</td><td class="r mono">' . self::num($p['n']) . '</td></tr>';
            }
            $out .= '</tbody></table>';
        }
        $out .= '</section>';

        // Events
        $listed = array_reverse(array_slice($this->events, -self::MAX_LISTED));
        $out .= '<section class="card" id="events"><div class="card-h"><h2>Ereignisse</h2><span class="count"><span id="ev-count">' . count($listed) . '</span>'
            . (count($this->events) > count($listed) ? ' von ' . self::num(count($this->events)) . ' · neueste zuerst' : ' · neueste zuerst') . '</span></div>'
            . '<div class="tools"><div class="chips" role="group" aria-label="Nach Aktion filtern"><button type="button" class="chip" data-filter="all" aria-pressed="true">Alle</button>';
        foreach (self::ACTIONS as $a) {
            $out .= '<button type="button" class="chip" data-filter="' . $a . '" aria-pressed="false">' . self::ACTION_LABELS[$a] . ' <span class="mono">' . $byAction[$a] . '</span></button>';
        }
        $out .= '</div><input id="q" type="search" placeholder="IP, Pfad, Signal, Incident-ID …" aria-label="Ereignisse durchsuchen" autocomplete="off"></div>';
        if ($listed === []) {
            $out .= '<p class="empty">Keine Ereignisse im Zeitraum.</p>';
        }
        $out .= '<div class="evs">';
        foreach ($listed as $e) {
            $out .= $this->event($e);
        }
        $out .= '</div><p class="empty" id="ev-none" hidden>Kein Ereignis passt zum Filter.</p></section>';

        $out .= '</main><footer class="wrap foot"><span>Guardian ' . $h($this->version) . ' · erzeugt ' . $generated . ' · <code>guardian report --html</code></span><span>nasty<span class="acc">.codes</span></span></footer>'
            . '<script>' . self::JS . '</script></body></html>';

        return $out;
    }

    private function totalLabel(): string
    {
        return self::num(count($this->events));
    }

    /** @param array<string, mixed> $e */
    private function event(array $e): string
    {
        $h = self::e(...);
        $action = self::action($e);
        $enforced = (bool) ($e['enforced'] ?? true);
        $signals = self::signals($e);
        $ids = array_map(static fn ($s) => (string) ($s['id'] ?? ''), $signals);
        $time = (int) strtotime((string) ($e['time'] ?? ''));
        $uri = (string) ($e['uri'] ?? '');
        $ip = (string) ($e['ip'] ?? '');
        $incident = (string) ($e['incident'] ?? '');
        $search = mb_strtolower(implode(' ', [$ip, $uri, $incident, implode(' ', $ids), (string) ($e['ua'] ?? ''), (string) ($e['reason'] ?? '')]));

        $out = '<details class="ev" data-action="' . $action . '" data-text="' . $h($search) . '"><summary>'
            . '<span class="mono t">' . $h(date('d.m. H:i:s', $time)) . '</span>'
            . '<span>' . self::actionTag($action, $enforced) . '</span>'
            . '<span class="mono ip-c">' . $h($ip) . '</span>'
            . '<span class="req"><span class="mono m">' . $h((string) ($e['method'] ?? '')) . '</span> <span class="mono u" title="' . $h($uri) . '">' . $h($uri) . '</span></span>'
            . '<span class="mono sig">' . $h($ids[0] ?? '') . (count($ids) > 1 ? ' <span class="more">+' . (count($ids) - 1) . '</span>' : '') . '</span>'
            . '</summary><div class="ev-b">'
            . '<dl><dt>Entscheidung</dt><dd>' . $h((string) ($e['reason'] ?? '')) . (!$enforced ? ' <span class="tag">nur protokolliert</span>' : '') . '</dd>'
            . '<dt>Incident</dt><dd class="mono">' . $h($incident !== '' ? $incident : '–') . '</dd>'
            . '<dt>Host</dt><dd class="mono">' . $h((string) ($e['host'] ?? '')) . '</dd>'
            . '<dt>Punkte</dt><dd class="mono">Anfrage ' . $h((string) ($e['request_score'] ?? 0)) . ' · Client ' . $h((string) ($e['client_score'] ?? 0)) . '</dd>'
            . '<dt>User-Agent</dt><dd class="mono ua">' . $h((string) ($e['ua'] ?? '') !== '' ? (string) $e['ua'] : '–') . '</dd></dl>';
        if ($signals !== []) {
            $out .= '<ul class="sigs">';
            foreach ($signals as $s) {
                $out .= '<li><div><span class="mono sid">' . $h((string) ($s['id'] ?? '')) . '</span> <span class="mono sc">' . $h((string) ($s['score'] ?? '')) . '</span> ' . $h((string) ($s['message'] ?? '')) . '</div>';
                if (($s['location'] ?? '') !== '' || ($s['evidence'] ?? '') !== '') {
                    $out .= '<div class="ev-x"><span class="mono loc">' . $h((string) ($s['location'] ?? '')) . '</span><code>' . $h((string) ($s['evidence'] ?? '')) . '</code></div>';
                }
                $out .= '</li>';
            }
            $out .= '</ul>';
        }

        return $out . '</div></details>';
    }

    /** Stacked bars per hour (one day) or per day. */
    private function timeline(): string
    {
        $hourly = $this->days === 1;
        $step = $hourly ? 3600 : 86400;
        $count = $hourly ? 24 : $this->days;
        $end = $hourly ? intdiv($this->now, 3600) * 3600 : (int) strtotime('today', $this->now);
        $start = $end - ($count - 1) * $step;
        $buckets = array_fill(0, $count, array_fill_keys(self::ACTIONS, 0));
        foreach ($this->events as $e) {
            $t = (int) strtotime((string) ($e['time'] ?? ''));
            $i = $hourly ? intdiv($t - $start, $step) : (int) round(((int) strtotime('today', $t) - $start) / $step);
            if ($i >= 0 && $i < $count) {
                $buckets[$i][self::action($e)]++;
            }
        }
        $max = max(1, ...array_map('array_sum', $buckets));
        $nice = self::niceMax($max);

        $w = 960;
        $hgt = 220;
        $left = 40;
        $bottom = 24;
        $plotW = $w - $left - 8;
        $plotH = $hgt - $bottom - 8;
        $slot = $plotW / $count;
        $barW = max(2.0, min(36.0, $slot * 0.64));
        $svg = '<svg class="chart" viewBox="0 0 ' . $w . ' ' . $hgt . '" role="img" aria-label="Ereignisse pro ' . ($hourly ? 'Stunde' : 'Tag') . '">';
        foreach ([0, 0.5, 1] as $f) {
            $y = round(8 + $plotH * (1 - $f), 1);
            $svg .= '<line class="grid" x1="' . $left . '" x2="' . ($w - 8) . '" y1="' . $y . '" y2="' . $y . '"/>'
                . '<text class="ax" x="' . ($left - 8) . '" y="' . ($y + 4) . '" text-anchor="end">' . self::num((int) round($nice * $f)) . '</text>';
        }
        $labelEvery = $hourly ? 3 : max(1, (int) ceil($count / 10));
        foreach ($buckets as $i => $b) {
            $x = $left + $slot * $i + ($slot - $barW) / 2;
            $y = 8 + $plotH;
            $t = $start + $i * $step;
            $tip = ($hourly ? date('d.m. H:00', $t) : date('d.m.Y', $t)) . ' — ' . self::num(array_sum($b)) . ' Ereignisse';
            foreach (self::ACTIONS as $a) {
                if ($b[$a] > 0) {
                    $tip .= "\n" . self::ACTION_LABELS[$a] . ': ' . self::num($b[$a]);
                }
            }
            $svg .= '<g><title>' . self::e($tip) . '</title><rect class="hit" x="' . round($left + $slot * $i, 1) . '" y="8" width="' . round($slot, 1) . '" height="' . $plotH . '"/>';
            foreach (array_reverse(self::ACTIONS) as $a) {
                if ($b[$a] === 0) {
                    continue;
                }
                $bh = max(1.5, $plotH * $b[$a] / $nice);
                $y -= $bh;
                $svg .= '<rect class="b-' . $a . '" x="' . round($x, 1) . '" y="' . round($y, 1) . '" width="' . round($barW, 1) . '" height="' . round($bh, 1) . '" rx="1.5"/>';
            }
            $svg .= '</g>';
            if ($i % $labelEvery === 0) {
                $svg .= '<text class="ax" x="' . round($left + $slot * $i + $slot / 2, 1) . '" y="' . ($hgt - 6) . '" text-anchor="middle">' . ($hourly ? date('H', $t) : date('d.m.', $t)) . '</text>';
            }
        }

        return $svg . '</svg>';
    }

    /** @param list<array{0: string, 1: int, 2: string, 3?: string}> $rows label, count, category, description */
    private function bars(array $rows, string $empty, bool $mono = false): string
    {
        if ($rows === []) {
            return '<p class="empty">' . self::e($empty) . '</p>';
        }
        $max = max(1, ...array_map(static fn ($r) => $r[1], $rows));
        $out = '<ul class="bars">';
        foreach ($rows as $r) {
            $out .= '<li' . (isset($r[3]) && $r[3] !== '' ? ' title="' . self::e($r[3]) . '"' : '') . '><span class="bl' . ($mono ? ' mono' : '') . '">' . self::e($r[0]) . '</span>'
                . '<span class="bt"><span class="bf' . (in_array($r[2], ['recon', 'bot', 'rate', 'protocol', 'evasion'], true) ? ' bf-soft' : '') . '" style="width:' . round(100 * $r[1] / $max, 1) . '%"></span></span>'
                . '<span class="bn mono">' . self::num($r[1]) . '</span></li>';
        }

        return $out . '</ul>';
    }

    /** @param array<string, mixed> $e */
    private static function action(array $e): string
    {
        $a = (string) ($e['action'] ?? 'allow');

        return in_array($a, self::ACTIONS, true) ? $a : 'allow';
    }

    /**
     * @param array<string, mixed> $e
     * @return list<array<string, mixed>>
     */
    private static function signals(array $e): array
    {
        return array_values(array_filter((array) ($e['signals'] ?? []), 'is_array'));
    }

    private static function actionTag(string $action, bool $enforced): string
    {
        return '<span class="tag tag-' . $action . '">' . self::ACTION_LABELS[$action] . ($enforced ? '' : ' <span class="star" title="nur protokolliert">*</span>') . '</span>';
    }

    private static function niceMax(int $n): int
    {
        $mag = 10 ** (int) floor(log10(max(1, $n)));
        foreach ([1, 2, 2.5, 5, 10] as $f) {
            if ($n <= $f * $mag) {
                return max(2, (int) ($f * $mag));
            }
        }

        return $n;
    }

    private static function duration(int $seconds): string
    {
        return match (true) {
            $seconds >= 3600 => intdiv($seconds, 3600) . ' h ' . intdiv($seconds % 3600, 60) . ' min',
            $seconds >= 60 => intdiv($seconds, 60) . ' min',
            default => max(0, $seconds) . ' s',
        };
    }

    private static function num(int $n): string
    {
        return number_format($n, 0, ',', '.');
    }

    private static function e(string $s): string
    {
        return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }

    private const CSS = <<<'CSS'
:root{--bg:#0c0c0b;--fg:#ede9df;--muted:rgba(237,233,223,.64);--subtle:rgba(237,233,223,.42);--surface:#141412;--surface-2:#1b1a17;--line:rgba(237,233,223,.12);--line-strong:rgba(237,233,223,.36);--accent:#ff6a3d;--accent-soft:rgba(255,106,61,.14);--danger:#ef5a43;--warning:#d98a3d;--success:#3fa874;--c-ban:#ef5a43;--c-block:#ff8a5c;--c-challenge:#d9a441;--c-throttle:rgba(237,233,223,.5);--c-allow:rgba(237,233,223,.18);--shadow:0 18px 50px -30px rgba(0,0,0,.8);color-scheme:dark;
--f-display:"Bricolage Grotesque","Helvetica Neue",Arial,sans-serif;--f-body:"Instrument Sans","Helvetica Neue",Arial,sans-serif;--f-mono:"JetBrains Mono",SFMono-Regular,Menlo,Consolas,monospace;--f-serif:"Instrument Serif",Georgia,"Times New Roman",serif}
@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){--bg:#f4f2ec;--fg:#14130f;--muted:rgba(20,19,15,.64);--subtle:rgba(20,19,15,.42);--surface:#ebe8df;--surface-2:#e3dfd4;--line:rgba(20,19,15,.12);--line-strong:rgba(20,19,15,.34);--accent:#ff4a1c;--accent-soft:rgba(255,74,28,.12);--danger:#c8321f;--warning:#b6651a;--success:#1f7a4d;--c-ban:#c8321f;--c-block:#ff4a1c;--c-challenge:#b6651a;--c-throttle:rgba(20,19,15,.45);--c-allow:rgba(20,19,15,.16);--shadow:0 18px 50px -30px rgba(20,19,15,.35);color-scheme:light}}
:root[data-theme="light"]{--bg:#f4f2ec;--fg:#14130f;--muted:rgba(20,19,15,.64);--subtle:rgba(20,19,15,.42);--surface:#ebe8df;--surface-2:#e3dfd4;--line:rgba(20,19,15,.12);--line-strong:rgba(20,19,15,.34);--accent:#ff4a1c;--accent-soft:rgba(255,74,28,.12);--danger:#c8321f;--warning:#b6651a;--success:#1f7a4d;--c-ban:#c8321f;--c-block:#ff4a1c;--c-challenge:#b6651a;--c-throttle:rgba(20,19,15,.45);--c-allow:rgba(20,19,15,.16);--shadow:0 18px 50px -30px rgba(20,19,15,.35);color-scheme:light}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;background:var(--bg);color:var(--fg);font:400 15px/1.55 var(--f-body);-webkit-font-smoothing:antialiased}
.wrap{max-width:92rem;margin:0 auto;padding:0 clamp(16px,4vw,48px)}
a{color:inherit}code,.mono{font-family:var(--f-mono);font-size:.86em}
.bar{position:sticky;top:0;z-index:5;background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.bar-in{display:flex;align-items:center;justify-content:space-between;height:64px;gap:16px}
.mark{text-decoration:none;display:flex;align-items:baseline;gap:2px}.mark-a{font:500 21px/1 var(--f-display);letter-spacing:-.035em}.mark-b{font:500 13px/1 var(--f-mono);color:var(--accent)}
.bar-r{display:flex;gap:8px}
.pill{display:inline-flex;align-items:center;gap:8px;height:34px;padding:0 16px;border-radius:999px;font:500 11px/1 var(--f-mono);letter-spacing:.14em;text-transform:uppercase;background:var(--fg);color:var(--bg);border:0}
.pill-line{background:transparent;color:var(--fg);border:1px solid var(--line-strong)}button.pill{cursor:pointer}button.pill:hover{border-color:var(--fg)}
.dot{width:7px;height:7px;border-radius:50%}.dot-ok{background:var(--success);box-shadow:0 0 0 3px color-mix(in srgb,var(--success) 25%,transparent)}.dot-warn{background:var(--warning);box-shadow:0 0 0 3px color-mix(in srgb,var(--warning) 25%,transparent)}
.hero{padding:clamp(40px,7vw,88px) 0 clamp(24px,4vw,40px)}
.eyebrow{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;font:500 11px/1.4 var(--f-mono);letter-spacing:.14em;text-transform:uppercase;color:var(--accent);margin-bottom:28px}.eyebrow-r{color:var(--subtle)}
h1{margin:0;font-weight:500}.h1-a{display:block;font:500 clamp(38px,6.4vw,84px)/.98 var(--f-display);letter-spacing:-.045em}.h1-b{display:block;font:italic 400 clamp(32px,5.4vw,72px)/1.05 var(--f-serif);color:var(--accent);letter-spacing:-.02em;margin-top:4px}
.note{max-width:44rem;margin:28px 0 0;padding:14px 18px;border:1px solid color-mix(in srgb,var(--warning) 45%,transparent);background:color-mix(in srgb,var(--warning) 10%,transparent);border-radius:8px;color:var(--fg)}
.tiles{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:1px;background:var(--line);border:1px solid var(--line);border-radius:14px;overflow:hidden;margin-bottom:24px}
.tile{background:var(--bg);padding:20px 22px}.label{font:500 11px/1.4 var(--f-mono);letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.fig{font:500 clamp(28px,3.2vw,42px)/1.1 var(--f-display);letter-spacing:-.035em;margin:10px 0 4px;font-variant-numeric:tabular-nums}.hint{font-size:13px;color:var(--subtle)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:22px 24px;margin-bottom:24px;min-width:0}
.card-h{display:flex;align-items:baseline;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:16px}
h2{margin:0;font:500 22px/1.1 var(--f-display);letter-spacing:-.028em}.count{font:500 11px/1 var(--f-mono);letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px}.grid2>.card{margin-bottom:24px}
.legend{display:flex;flex-wrap:wrap;gap:14px;font:500 11px/1 var(--f-mono);letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}.legend span{display:inline-flex;align-items:center;gap:6px}
.sw{width:10px;height:10px;border-radius:2px;display:inline-block}.sw-ban{background:var(--c-ban)}.sw-block{background:var(--c-block)}.sw-challenge{background:var(--c-challenge)}.sw-throttle{background:var(--c-throttle)}.sw-allow{background:var(--c-allow)}
.chart{width:100%;height:auto;display:block}.chart .grid{stroke:var(--line);stroke-width:1}.chart .ax{fill:var(--subtle);font:500 10px var(--f-mono)}.chart .hit{fill:transparent}.chart g:hover .hit{fill:var(--line)}
.b-ban{fill:var(--c-ban)}.b-block{fill:var(--c-block)}.b-challenge{fill:var(--c-challenge)}.b-throttle{fill:var(--c-throttle)}.b-allow{fill:var(--c-allow)}
table{width:100%;border-collapse:collapse;font-size:14px}th{text-align:left;font:500 10.5px/1.4 var(--f-mono);letter-spacing:.14em;text-transform:uppercase;color:var(--subtle);padding:0 10px 10px 0;border-bottom:1px solid var(--line)}
td{padding:11px 10px 11px 0;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}.r{text-align:right;padding-right:0;padding-left:12px}
.sub{font-size:12.5px;color:var(--subtle);margin-top:2px}.ip{font-family:var(--f-mono);font-size:13px;text-decoration:none;border-bottom:1px solid var(--line-strong)}.ip:hover{color:var(--accent);border-color:var(--accent)}
.path{max-width:0;width:70%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tag{display:inline-flex;align-items:center;gap:4px;padding:3px 8px;border-radius:999px;font:500 10px/1.2 var(--f-mono);letter-spacing:.1em;text-transform:uppercase;border:1px solid var(--line-strong);color:var(--muted);white-space:nowrap}
.tag-ban{color:var(--c-ban);border-color:color-mix(in srgb,var(--c-ban) 55%,transparent);background:color-mix(in srgb,var(--c-ban) 12%,transparent)}.tag-block{color:var(--c-block);border-color:color-mix(in srgb,var(--c-block) 55%,transparent);background:color-mix(in srgb,var(--c-block) 10%,transparent)}
.tag-challenge{color:var(--c-challenge);border-color:color-mix(in srgb,var(--c-challenge) 55%,transparent)}.star{color:var(--subtle)}
.bars{list-style:none;margin:0;padding:0;display:grid;gap:10px}.bars li{display:grid;grid-template-columns:minmax(0,11rem) 1fr 3.5rem;align-items:center;gap:12px;font-size:14px}
.bl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.bt{height:8px;background:var(--line);border-radius:999px;overflow:hidden}.bf{display:block;height:100%;background:var(--accent);border-radius:999px}.bf-soft{background:var(--line-strong)}.bn{text-align:right;color:var(--muted)}
.empty{color:var(--subtle);margin:6px 0}
.tools{display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:center;margin-bottom:12px}.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{height:32px;padding:0 14px;border-radius:999px;border:1px solid var(--line-strong);background:transparent;color:var(--fg);font:500 10.5px/1 var(--f-mono);letter-spacing:.12em;text-transform:uppercase;cursor:pointer}.chip .mono{color:var(--subtle);font-size:10px}.chip[aria-pressed="true"]{background:var(--fg);color:var(--bg);border-color:var(--fg)}.chip[aria-pressed="true"] .mono{color:inherit;opacity:.6}
#q{height:36px;min-width:min(100%,20rem);padding:0 14px;border-radius:999px;border:1px solid var(--line-strong);background:var(--bg);color:var(--fg);font:14px var(--f-body)}#q:focus,.chip:focus-visible,button:focus-visible,summary:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.evs{border-top:1px solid var(--line)}.ev{border-bottom:1px solid var(--line)}.ev summary{display:grid;grid-template-columns:8.5rem 7.5rem 10rem minmax(0,1fr) minmax(0,12rem);gap:12px;align-items:center;padding:10px 4px;cursor:pointer;list-style:none;font-size:13.5px}.ev summary::-webkit-details-marker{display:none}.ev summary:hover{background:var(--surface-2)}
.ev .t{color:var(--muted);white-space:nowrap}.req{overflow:hidden;white-space:nowrap;text-overflow:ellipsis}.req .m{color:var(--subtle)}.sig{color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.more{color:var(--subtle)}.ip-c{overflow:hidden;text-overflow:ellipsis}
.ev[open] summary{background:var(--surface-2)}.ev-b{padding:14px 4px 18px;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.3fr);gap:24px;background:var(--surface-2)}
dl{margin:0;display:grid;grid-template-columns:7rem minmax(0,1fr);gap:6px 12px;font-size:13.5px}dt{font:500 10.5px/1.9 var(--f-mono);letter-spacing:.12em;text-transform:uppercase;color:var(--subtle)}dd{margin:0;overflow-wrap:anywhere}.ua{color:var(--muted)}
.sigs{list-style:none;margin:0;padding:0;display:grid;gap:12px;font-size:13.5px}.sid{color:var(--accent)}.sc{color:var(--subtle)}.ev-x{margin-top:6px;display:grid;gap:4px}.loc{color:var(--subtle);font-size:11.5px}.ev-x code{display:block;padding:8px 10px;border-radius:4px;background:var(--bg);border:1px solid var(--line);white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}
.foot{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;padding-top:8px;padding-bottom:48px;font:500 11px/1.6 var(--f-mono);letter-spacing:.08em;color:var(--subtle)}.foot code{font-size:inherit}.acc{color:var(--accent)}
@media (max-width:1100px){.tiles{grid-template-columns:repeat(3,minmax(0,1fr))}.ev summary{grid-template-columns:7.5rem 7rem minmax(0,1fr);}.ev summary .ip-c,.ev summary .sig{display:none}}
@media (max-width:760px){.grid2{grid-template-columns:minmax(0,1fr);gap:0}.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.card{padding:18px 16px}.ev-b{grid-template-columns:minmax(0,1fr)}.ev summary{grid-template-columns:auto minmax(0,1fr);gap:6px 12px}.ev summary .req{grid-column:1/-1}.bars li{grid-template-columns:minmax(0,8rem) 1fr 3rem}#q{width:100%}.pill{padding:0 12px}}
@media print{.bar{position:static}.tools,#theme{display:none}.ev summary{break-inside:avoid}}
CSS;

    private const JS = <<<'JS'
(()=>{const q=document.getElementById('q'),chips=[...document.querySelectorAll('[data-filter]')],rows=[...document.querySelectorAll('.ev')],count=document.getElementById('ev-count'),none=document.getElementById('ev-none');let act='all';
const apply=()=>{const t=q?q.value.trim().toLowerCase():'';let n=0;for(const r of rows){const ok=(act==='all'||r.dataset.action===act)&&(!t||r.dataset.text.includes(t));r.hidden=!ok;if(ok)n++}if(count)count.textContent=n;if(none)none.hidden=n>0||rows.length===0};
const pick=f=>{act=f;chips.forEach(c=>c.setAttribute('aria-pressed',c.dataset.filter===f?'true':'false'));apply()};
chips.forEach(c=>c.addEventListener('click',()=>pick(c.dataset.filter)));if(q)q.addEventListener('input',apply);
document.querySelectorAll('[data-ip]').forEach(a=>a.addEventListener('click',e=>{e.preventDefault();if(q)q.value=a.dataset.ip;pick('all');document.getElementById('events').scrollIntoView({behavior:'smooth'})}));
const root=document.documentElement,btn=document.getElementById('theme');let saved=null;try{saved=localStorage.getItem('guardian-theme')}catch(e){}if(saved)root.dataset.theme=saved;
if(btn)btn.addEventListener('click',()=>{const dark=root.dataset.theme?root.dataset.theme==='dark':!matchMedia('(prefers-color-scheme: light)').matches;root.dataset.theme=dark?'light':'dark';try{localStorage.setItem('guardian-theme',root.dataset.theme)}catch(e){}});})();
JS;
}
