<?php

declare(strict_types=1);

namespace Guardian\Http;

use Guardian\Config;
use Guardian\Decision\Action;
use Guardian\Decision\Decision;

/**
 * Renders the responses Guardian answers with. Pages are self-contained (no external assets),
 * disclose nothing about the detection logic, and are never cacheable.
 */
final class Responder
{
    public const SOLUTION_HEADER = 'X-Guardian-Solution';

    public function __construct(private readonly Config $config)
    {
    }

    public function forDecision(Decision $decision, Request $request, ?string $challengeToken = null): Response
    {
        $headers = [
            'Cache-Control' => 'no-store, no-cache, must-revalidate, max-age=0',
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'no-referrer',
        ];
        if ($decision->incident !== '') {
            $headers['X-Guardian-Incident'] = $decision->incident;
        }

        if ($decision->action === Action::CHALLENGE && $challengeToken !== null) {
            $headers['Content-Type'] = 'text/html; charset=utf-8';
            $nonce = bin2hex(random_bytes(12));
            $headers['Content-Security-Policy'] = "default-src 'none'; script-src 'nonce-{$nonce}'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

            return new Response(429, $this->challengePage($challengeToken, (int) ($decision->context['difficulty'] ?? 16), $nonce), $headers + ['Retry-After' => '1']);
        }

        [$status, $title, $text] = match ($decision->action) {
            Action::THROTTLE => [429, 'Too many requests', 'You are sending requests too quickly. Please wait a moment and try again.'],
            Action::BAN => [(int) $this->config->get('response.block_status', 403), 'Access temporarily restricted', 'Your access to this site has been temporarily restricted because of suspicious activity from your network.'],
            default => [(int) $this->config->get('response.block_status', 403), 'Request blocked', 'This request was blocked by the site\'s security system.'],
        };
        if ($decision->retryAfter > 0) {
            $headers['Retry-After'] = (string) $decision->retryAfter;
        }

        if ($request->wantsJson()) {
            $headers['Content-Type'] = 'application/json';
            $body = ['error' => $decision->action === Action::THROTTLE ? 'rate_limited' : 'request_blocked', 'message' => $text];
            if ($this->config->bool('response.show_incident_id')) {
                $body['incident'] = $decision->incident;
            }
            if ($decision->retryAfter > 0) {
                $body['retry_after'] = $decision->retryAfter;
            }

            return new Response($status, (string) json_encode($body, JSON_UNESCAPED_SLASHES), $headers);
        }

        $headers['Content-Type'] = 'text/html; charset=utf-8';
        $headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        $template = $this->config->get('response.block_template');
        if (is_string($template) && is_file($template)) {
            return new Response($status, self::renderTemplate($template, [
                'status' => $status, 'title' => $title, 'message' => $text, 'incident' => $decision->incident,
                'retryAfter' => $decision->retryAfter, 'action' => $decision->action->value,
            ]), $headers);
        }

        return new Response($status, $request->method === 'HEAD' ? '' : $this->page($title, $text, $decision), $headers);
    }

    /** @param array<string, mixed> $vars */
    private static function renderTemplate(string $file, array $vars): string
    {
        ob_start();
        (static function (string $__file, array $__vars): void {
            extract($__vars, EXTR_SKIP);
            include $__file;
        })($file, $vars);

        return (string) ob_get_clean();
    }

    private function page(string $title, string $text, Decision $decision): string
    {
        $e = static fn (string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $extra = '';
        if ($this->config->bool('response.show_incident_id') && $decision->incident !== '') {
            $extra .= '<p class="ref">Reference: <code>' . $e($decision->incident) . '</code></p>';
        }
        if ($decision->retryAfter > 0) {
            $extra .= '<p class="ref">You may try again in ' . $e(self::humanize($decision->retryAfter)) . '.</p>';
        }
        $contact = $this->config->get('response.contact');
        if (is_string($contact) && $contact !== '') {
            $extra .= '<p class="ref">If you believe this is a mistake, contact ' . $e($contact) . ' and quote the reference above.</p>';
        } elseif ($decision->incident !== '' && $this->config->bool('response.show_incident_id')) {
            $extra .= '<p class="ref">If you believe this is a mistake, contact the site owner and quote the reference above.</p>';
        }

        return self::layout($e($title), '<h1>' . $e($title) . '</h1><p>' . $e($text) . '</p>' . $extra);
    }

    private function challengePage(string $token, int $difficulty, string $nonce): string
    {
        $tokenJs = json_encode($token, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
        $header = self::SOLUTION_HEADER;
        $script = <<<JS
(function(){
var T={$tokenJs},D={$difficulty},S=document.getElementById('s');
var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
function sha(m){var l=m.length,w=[],i,j,H=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225];
var b=[];for(i=0;i<l;i++)b.push(m.charCodeAt(i)&255);b.push(128);while(b.length%64!==56)b.push(0);var bl=l*8;b.push(0,0,0,0,(bl>>>24)&255,(bl>>>16)&255,(bl>>>8)&255,bl&255);
for(i=0;i<b.length;i+=64){for(j=0;j<16;j++)w[j]=(b[i+4*j]<<24)|(b[i+4*j+1]<<16)|(b[i+4*j+2]<<8)|b[i+4*j+3];
for(j=16;j<64;j++){var x=w[j-15],y=w[j-2];w[j]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+w[j-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+w[j-16])|0;}
var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],h=H[6],k=H[7];
for(j=0;j<64;j++){var t1=(k+((f>>>6|f<<26)^(f>>>11|f<<21)^(f>>>25|f<<7))+((f&g)^(~f&h))+K[j]+w[j])|0,t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&c)^(a&d)^(c&d)))|0;k=h;h=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+c)|0;H[2]=(H[2]+d)|0;H[3]=(H[3]+e)|0;H[4]=(H[4]+f)|0;H[5]=(H[5]+g)|0;H[6]=(H[6]+h)|0;H[7]=(H[7]+k)|0;}return H;}
function ok(H){var bits=D,i=0;while(bits>=32){if(H[i]!==0)return false;bits-=32;i++;}return bits===0||(H[i]>>>(32-bits))===0;}
var n=0,p=T+':';function run(){var end=n+5000;for(;n<end;n++){var s=n.toString(36);if(ok(sha(p+s))){done(s);return;}}S.textContent='Checking your browser… ('+n+')';setTimeout(run,0);}
function done(s){S.textContent='Verified. Loading…';var x=new XMLHttpRequest();x.open('POST',location.href,true);x.setRequestHeader('{$header}',T+'|'+s);
x.onload=function(){if(x.status===204){location.reload();}else{S.textContent='Verification failed. Please reload the page.';}};x.onerror=function(){S.textContent='Network error. Please reload the page.';};x.send('');}
setTimeout(run,50);})();
JS;

        return self::layout('Checking your browser', '<h1>Checking your browser</h1><p>This site protects itself against automated traffic. Your browser is completing a short security check and you will be redirected automatically.</p><p id="s" class="ref">Starting&hellip;</p><noscript><p class="ref">Please enable JavaScript to continue.</p></noscript>', '<script nonce="' . $nonce . '">' . $script . '</script>');
    }

    private static function layout(string $title, string $content, string $scripts = ''): string
    {
        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>' . $title . '</title>'
            . '<style>html{font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1f2328;background:#f6f8fa}body{margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}'
            . 'main{max-width:34rem;margin:1.5rem;padding:2rem 2.25rem;background:#fff;border:1px solid #d0d7de;border-radius:12px}h1{font-size:1.35rem;margin:0 0 .75rem}p{margin:.5rem 0}.ref{color:#59636e;font-size:.9rem}code{background:#eff2f5;padding:.1rem .35rem;border-radius:4px}'
            . '@media (prefers-color-scheme:dark){html{color:#e6edf3;background:#0d1117}main{background:#161b22;border-color:#30363d}.ref{color:#9198a1}code{background:#262c36}}</style></head><body><main>'
            . $content . '</main>' . $scripts . '</body></html>';
    }

    private static function humanize(int $seconds): string
    {
        return match (true) {
            $seconds >= 3600 => round($seconds / 3600, 1) . ' hours',
            $seconds >= 60 => (int) ceil($seconds / 60) . ' minutes',
            default => $seconds . ' seconds',
        };
    }
}
