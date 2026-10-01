<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Inspection\Input;

/**
 * Cross-site scripting detection based on what a browser would *execute*, not on the
 * mere presence of markup. Harmless formatting (<b>, <a href="https://...">, <p>) is
 * ignored so rich-text fields keep working; script elements, event handlers, script
 * URLs, attribute/JS-string breakouts and template expressions are flagged.
 */
final class XssDetector implements InputDetector
{
    /** DOM event handler attributes (a curated list of the ones seen in real payloads + all common ones). */
    private const EVENTS = 'abort|activate|afterprint|afterscriptexecute|animationcancel|animationend|animationiteration|animationstart|auxclick|beforeactivate|beforecopy|beforecut|beforedeactivate|beforeinput|beforepaste|beforeprint|beforescriptexecute|beforetoggle|beforeunload|begin|blur|bounce|canplay|canplaythrough|change|click|close|contextmenu|copy|cuechange|cut|dblclick|drag|dragend|dragenter|dragexit|dragleave|dragover|dragstart|drop|durationchange|end|ended|error|finish|focus|focusin|focusout|formdata|fullscreenchange|hashchange|input|invalid|keydown|keypress|keyup|load|loadeddata|loadedmetadata|loadend|loadstart|message|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|mousewheel|move|pagehide|pageshow|paste|pause|play|playing|pointercancel|pointerdown|pointerenter|pointerleave|pointermove|pointerout|pointerover|pointerrawupdate|pointerup|popstate|progress|ratechange|readystatechange|repeat|reset|resize|scroll|scrollend|search|seeked|seeking|select|selectionchange|selectstart|show|start|stalled|storage|submit|suspend|timeupdate|toggle|touchend|touchmove|touchstart|transitioncancel|transitionend|transitionrun|transitionstart|unhandledrejection|unload|volumechange|waiting|webkitanimationend|webkitanimationiteration|webkitanimationstart|webkittransitionend|wheel|zoom';

    private const DANGEROUS_TAGS = [
        'script' => 100, 'iframe' => 80, 'frame' => 70, 'frameset' => 60, 'object' => 75, 'embed' => 75,
        'applet' => 75, 'base' => 70, 'meta' => 45, 'svg' => 25, 'math' => 25, 'xss' => 40, 'portal' => 60,
        'isindex' => 50, 'xmp' => 30, 'noembed' => 20, 'template' => 15, 'style' => 20, 'link' => 30,
        'form' => 25, 'xml' => 30, 'import' => 40, 'set' => 30, 'animate' => 30, 'handler' => 40,
    ];

    private const JS_SINKS = 'alert|prompt|confirm|eval|fetch|import|setTimeout|setInterval|Function|atob|String\.fromCharCode|document\.(?:cookie|domain|write|writeln|location)|window\.(?:location|name|open)|location\.(?:href|replace|assign)|top\s*\[|self\s*\[|parent\s*\[|globalThis|constructor|XMLHttpRequest|navigator\.sendBeacon|\$\.getScript|jQuery';

    public function inspect(Input $input, string $value): array
    {
        if (strlen($value) < 4 || strpbrk($value, '<>"\'`:=(') === false) {
            return [];
        }
        $best = null;
        $consider = static function (string $id, float $score, string $msg, int $pos) use (&$best): void {
            if ($best === null || $score > $best[1]) {
                $best = [$id, $score, $msg, $pos];
            }
        };

        // 1. Markup
        if (str_contains($value, '<')) {
            if (preg_match_all('/<\s*\/?\s*([a-z][a-z0-9:_-]*)/i', $value, $tags, PREG_OFFSET_CAPTURE)) {
                foreach ($tags[1] as [$name, $pos]) {
                    $tag = strtolower($name);
                    if (str_contains($tag, ':')) { // namespaced: <x:script>, <svg:svg>
                        $tag = substr($tag, strrpos($tag, ':') + 1);
                    }
                    if (isset(self::DANGEROUS_TAGS[$tag])) {
                        $consider('xss.tag', (float) self::DANGEROUS_TAGS[$tag], "Potentially executable <{$tag}> element", (int) $pos);
                    }
                }
            }
            // Event handler inside a tag:  <img src=x onerror=...>  <svg/onload=...>  <a """ onclick='..'>
            if (preg_match('/<[a-z!?\/][^>]*?[\s\/"\'`](on(?:' . self::EVENTS . '))\s*=/is', $value, $m, PREG_OFFSET_CAPTURE)) {
                $consider('xss.event_handler', 100.0, "Inline event handler {$m[1][0]} on injected markup", (int) $m[1][1]);
            } elseif (preg_match('/<[a-z][^>]*?[\s\/"\'](on[a-z]{4,})\s*=/is', $value, $m, PREG_OFFSET_CAPTURE)) {
                $consider('xss.event_handler', 60.0, "Event-handler-like attribute {$m[1][0]} on injected markup", (int) $m[1][1]);
            }
            if (preg_match('/<meta[^>]+http-equiv\s*=\s*["\']?refresh[^>]+url\s*=/is', $value, $m, PREG_OFFSET_CAPTURE)) {
                $consider('xss.meta_refresh', 75.0, 'Meta refresh redirect injected', (int) $m[0][1]);
            }
            if (preg_match('/<\w[^>]*\b(?:src|href|action|formaction|data|xlink:href|poster|background|lowsrc|dynsrc)\s*=\s*["\'`]?\s*(?:javascript|vbscript|livescript)\s*:/is', self::squeeze($value), $m, PREG_OFFSET_CAPTURE)) {
                $consider('xss.script_url', 100.0, 'Script URL in an injected attribute', (int) $m[0][1]);
            }
            if (preg_match('/<!\[CDATA\[|<\?xml-stylesheet|<!ENTITY/i', $value, $m, PREG_OFFSET_CAPTURE)) {
                $consider('xss.markup_trick', 35.0, 'XML construct used to smuggle markup', (int) $m[0][1]);
            }
        }

        // 2. Attribute breakout without a tag:  " onmouseover="alert(1)   ' autofocus onfocus=alert(1) x='
        if (preg_match('/["\'`][^<>]{0,64}?[\s\/"\'`](on(?:' . self::EVENTS . '))\s*=/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.attribute_breakout', 85.0, "Quote breakout into event handler {$m[1][0]}", (int) $m[1][1]);
        }

        // 3. Script URLs (value used as href/src)
        $squeezed = self::squeeze($value);
        // A bare "javascript: the good parts" search is prose; an executable URL contains code punctuation.
        if (preg_match('/^[\x00-\x20]*(?:javascript|vbscript|livescript)\s*:.*[(`=\[;\\\\\/%.]/is', $squeezed)) {
            $consider('xss.script_url', 90.0, 'Value is a script URL', 0);
        } elseif (preg_match('/(?:^|["\'=(,]\s*)(?:javascript|vbscript)\s*:(?!\s)\S/i', $squeezed, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.script_url', 60.0, 'Script URL embedded in the value', (int) $m[0][1]);
        }
        if (preg_match('#^\s*data\s*:\s*(?:text/html|image/svg\+xml|application/(?:x-)?(?:javascript|ecmascript|xhtml\+xml))#i', $value)) {
            $consider('xss.data_url', 75.0, 'Data URL carrying an active document', 0);
        }

        // 4. JavaScript-string breakout followed by a sink: ';alert(1)//  "-alert(document.domain)-"  '+eval(atob(..))+'
        if (preg_match('/["\'`]\s*(?:[;)}\]]\s*|[-+*\/%^|&,?:]\s*)+(?:' . self::JS_SINKS . ')\s*(?:\(|`|\[|=(?!=))/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.js_breakout', 85.0, 'JavaScript string breakout into a dangerous call', (int) $m[0][1]);
        }
        // Template literal / tagged call: alert`1`, ${alert(1)}
        if (preg_match('/\b(?:alert|prompt|confirm|eval)\s*`[^`]*`/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.js_call', 70.0, 'Tagged template call to a JavaScript sink', (int) $m[0][1]);
        }
        // Bare sink call with a classic proof-of-concept argument
        if (preg_match('/\b(?:alert|prompt|confirm|console\.log)\s*\(\s*(?:document\.(?:domain|cookie)|window\.origin|origin|[\'"`]?(?:xss|1|0|document\.domain)[\'"`]?|\/xss\/\.source|String\.fromCharCode)/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.js_call', 60.0, 'JavaScript proof-of-concept call', (int) $m[0][1]);
        }
        if (preg_match('/\bdocument\s*\.\s*cookie\b|\bdocument\s*\[\s*[\'"`]cookie/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.cookie_access', 50.0, 'Access to document.cookie', (int) $m[0][1]);
        }

        // 5. CSS-based script execution (url(javascript:...) and legacy engines)
        if (preg_match('/url\s*\(\s*[\'"]?\s*(?:javascript|vbscript)\s*:/i', $squeezed, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.css_script', 90.0, 'Script URL inside CSS url()', (int) $m[0][1]);
        }
        if (preg_match('/expression\s*\(|-moz-binding\s*:|behavior\s*:\s*url\s*\(|@import\s+[\'"]?\s*javascript:/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.css_script', 60.0, 'CSS construct that can execute script', (int) $m[0][1]);
        }

        // 6. Client-side template injection (AngularJS / Vue sandbox escapes)
        if (preg_match('/\{\{[^}]*(?:constructor|\$on|\$eval|\$emit|toString\(\)\.constructor|\$parent|_c\.constructor|\$el\.ownerDocument)[^}]*\}\}/i', $value, $m, PREG_OFFSET_CAPTURE)) {
            $consider('xss.template_injection', 85.0, 'Client-side template sandbox escape', (int) $m[0][1]);
        }

        if ($best === null) {
            return [];
        }

        return [new Signal($best[0], 'xss', $best[1], $best[2], $input->location(), Signal::excerpt($value, $best[3]))];
    }

    /** Browsers strip tabs, newlines and other control characters inside URLs: "java\tscript:". */
    private static function squeeze(string $value): string
    {
        return preg_replace('/[\x00-\x1F]+/', '', $value) ?? $value;
    }
}
