<?php

declare(strict_types=1);

namespace Guardian\Detection;

use Guardian\Config;
use Guardian\Http\Request;

/**
 * Reconnaissance: requests for files that only exist on misconfigured servers (VCS metadata,
 * environment files, backups, admin tools, known-vulnerable endpoints) and self-identifying
 * attack tools. Individually these are probes; combined with 404 tracking in the behaviour
 * engine they reliably expose scanners within a handful of requests.
 */
final class ReconDetector implements RequestDetector
{
    /** @var list<array{0: string, 1: float, 2: string}> regex, score, description */
    private const PROBES = [
        ['#/\.(?:env|env\.[\w.-]+)$|/\.env/#i', 90.0, 'environment file (credentials)'],
        ['#/\.(?:git|svn|hg|bzr|cvs)(?:/|$)#i', 90.0, 'version control metadata'],
        ['#/\.(?:aws|ssh|docker|kube|azure|gcloud|config/gcloud)/|/\.(?:npmrc|pypirc|netrc|pgpass|my\.cnf|bash_history|zsh_history|git-credentials|s3cfg|boto)$#i', 90.0, 'credential file'],
        ['#/(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pub)?$#i', 90.0, 'SSH key'],
        ['#/\.ht(?:access|passwd)$|/web\.config$|/\.user\.ini$#i', 70.0, 'server configuration file'],
        ['#/(?:wp-config|config|configuration|settings|database|db|LocalSettings|local\.settings|parameters|app|secrets?)\.(?:php|inc|ya?ml|json|xml|ini|py|rb)[._~-]?(?:bak|old|orig|save|swp|swo|tmp|txt|dist|copy|backup|\d+|~)$#i', 85.0, 'configuration backup'],
        ['#/vendor/phpunit/.*/eval-stdin\.php|/phpunit/(?:src/)?Util/PHP/eval-stdin\.php#i', 95.0, 'PHPUnit RCE endpoint (CVE-2017-9841)'],
        ['#/_ignition/execute-solution#i', 95.0, 'Laravel Ignition RCE endpoint (CVE-2021-3129)'],
        ['#/(?:cgi-bin|cgi-sys|cgi-mod)/.*\.(?:sh|cgi|pl)$|/cgi-bin/(?:\.%2e|%2e%2e)#i', 70.0, 'CGI script probe'],
        ['#/(?:wp-content|wp-includes)/.*\.(?:sql|zip|tar|gz|bak)$#i', 70.0, 'WordPress backup probe'],
        ['#/(?:actuator/(?:env|heapdump|gateway|jolokia|logfile|threaddump)|jolokia|console/login/LoginForm\.jsp|manager/html|invoker/JMXInvokerServlet|jmx-console|web-console|solr/admin|api/jsonws/invoke|_cat/indices|_all/_search|hudson/script|script(?:Text)?$|druid/index\.html)#i', 60.0, 'Java/middleware admin endpoint'],
        ['#/(?:boaform|HNAP1|GponForm|cgi-bin/luci|setup\.cgi|tmUnblock\.cgi|shell\?cd|picsdesc\.xml|ctrlt/DeviceUpgrade|soap\.cgi|login\.cgi|stssys\.htm|vpn/\.\./vpns|remote/fgt_lang|dana-na/|\+CSCOE\+|owa/auth/x\.js|ecp/[\w]+\.js|mgmt/tm/util/bash|hsqldb|webtools/control/main)#i', 80.0, 'IoT/appliance exploit endpoint'],
        ['#/(?:phpinfo|info|php_info|pinfo|test|i|phpversion|php)\.php$#i', 40.0, 'PHP information page'],
        ['#/(?:phpmyadmin|phpMyAdmin|pma|myadmin|mysqladmin|sqladmin|dbadmin|db/admin|adminer(?:-[\d.]+(?:-\w+)?)?\.php|sqlite(?:manager)?|pgadmin)(?:/|$)#i', 40.0, 'database admin tool'],
        ['#/(?:backup|backups|dump|db|database|site|www|web|htdocs|public_html|html|wordpress|data|sql|mysql|export|old|archive|\d{4}[-_]?\d{2}[-_]?\d{2})\.(?:sql|sql\.gz|sql\.zip|zip|rar|7z|tar|tar\.gz|tgz|tar\.bz2|bak|dump)$#i', 60.0, 'backup archive'],
        ['#\.(?:sql|sqlite|sqlite3|db|mdb|dump)$#i', 40.0, 'database file'],
        ['#\.(?:bak|old|orig|save|swp|swo|tmp|~)$|~$|/\#[^/]+\#$#i', 30.0, 'editor/backup file'],
        ['#/(?:shell|cmd|c99|r57|wso|wso2|alfa|alfanew|b374k|indoxploit|leaf|mini|xleet|marijuana|up|uploader|sh3ll|webshell|bypass|0x|x)\.php$#i', 70.0, 'web shell'],
        ['#/(?:server-status|server-info|nginx_status|status\.php|fpm-status|elmah\.axd|trace\.axd)$#i', 50.0, 'server status page'],
        ['#/(?:\.DS_Store|Thumbs\.db|\.idea/|\.vscode/|sftp-config\.json|\.ftpconfig|composer\.(?:json|lock)$|package(?:-lock)?\.json$|yarn\.lock$|docker-compose\.ya?ml$|Dockerfile$|\.travis\.yml$|\.gitlab-ci\.yml$|Makefile$)#i', 35.0, 'development/deployment file'],
        ['#/(?:vendor|node_modules)/.+\.(?:php|js|json|md|lock)$#i', 25.0, 'dependency directory access'],
        ['#/(?:etc/passwd|proc/self/environ|win\.ini|boot\.ini)#i', 90.0, 'system file via URL path'],
    ];

    /** Tools that announce themselves. A legitimate visitor never sends these. */
    private const SCANNER_UA = '/\b(?:sqlmap|nikto|acunetix|netsparker|invicti|nessus|openvas|nuclei|masscan|zgrab|zmap|wpscan|joomscan|droopescan|dirbuster|dirb|gobuster|feroxbuster|ffuf|wfuzz|whatweb|arachni|skipfish|w3af|havij|commix|xsstrike|jaeles|httpx-toolkit|projectdiscovery|nmap scripting engine|nmap|burp ?(?:suite|collaborator)|appscan|webinspect|qualys|zap\/|owasp[ _-]?zap|paros|vega\/|grabber|brutus|hydra|medusa|metasploit|morfeus|zmeu|muieblackcat|l9scan|l9explore|leakix|censysinspect|expanse|internet-measurement|BackDoorBot|Fuzz Faster U Fool|CensysInspect|Go-http-client\/1\.1 \(scanner\)|Hello,? World|xfa1|Mozilla\/5\.0 zgrab)\b/i';

    /** Generic HTTP libraries: legitimate for APIs/integrations, so only weak evidence. */
    private const LIBRARY_UA = '/^(?:curl|wget|python-requests|python-urllib|python-httpx|aiohttp|Go-http-client|Java\/|Apache-HttpClient|okhttp|libwww-perl|LWP::|PHP\/|GuzzleHttp|axios|node-fetch|undici|Ruby|Faraday|reqwest|PostmanRuntime|httpie|Scrapy|colly|lua-resty-http|Wget)/i';

    public function __construct(private readonly Config $config)
    {
    }

    public function inspectRequest(Request $request): array
    {
        $out = [];
        $path = $request->path;

        if (!$this->ignored($path)) {
            $best = null;
            foreach (self::PROBES as [$regex, $score, $what]) {
                if (($best === null || $score > $best[1]) && preg_match($regex, $path)) {
                    $best = [$regex, $score, $what];
                }
            }
            foreach ((array) $this->config->get('recon.extra_paths', []) as $regex => $score) {
                if (is_string($regex) && @preg_match($regex, $path) === 1 && ($best === null || (float) $score > $best[1])) {
                    $best = [$regex, (float) $score, 'site-specific trap path'];
                }
            }
            if ($best !== null) {
                $out[] = new Signal('recon.sensitive_path', 'recon', $best[1], 'Probe for ' . $best[2], 'path', Signal::excerpt($path));
            }
            // WordPress endpoints on a site that is not WordPress
            if (preg_match('#^/(?:wp-login\.php|wp-admin/|xmlrpc\.php|wp-json/|wp-content/plugins/|wp-includes/)#i', $path) && !$this->isWordPress()) {
                $out[] = new Signal('recon.platform_mismatch', 'recon', 30.0, 'WordPress endpoint requested on a non-WordPress site', 'path', Signal::excerpt($path));
            }
        }

        $ua = $request->userAgent();
        if ($ua === '') {
            $out[] = new Signal('bot.empty_user_agent', 'bot', 10.0, 'No User-Agent header', 'header:user-agent');
        } elseif (preg_match(self::SCANNER_UA, $ua, $m)) {
            $out[] = new Signal('scanner.user_agent', 'scanner', 100.0, "Vulnerability scanner identified ({$m[0]})", 'header:user-agent', Signal::excerpt($ua));
        } elseif (preg_match(self::LIBRARY_UA, $ua, $m)) {
            $out[] = new Signal('bot.http_library', 'bot', 5.0, "Scripted HTTP client ({$m[0]})", 'header:user-agent', Signal::excerpt($ua));
        }

        foreach (['acunetix-aspect', 'acunetix-aspect-password', 'x-wipp', 'x-scanner', 'x-wvs-id', 'x-request-memo', 'x-originating-scanner', 'x-detectify'] as $h) {
            if ($request->hasHeader($h)) {
                $out[] = new Signal('scanner.header', 'scanner', 100.0, "Scanner fingerprint header {$h}", 'header:' . $h);
                break;
            }
        }

        return $out;
    }

    private function ignored(string $path): bool
    {
        foreach ($this->config->list('recon.ignore_paths') as $regex) {
            if (@preg_match((string) $regex, $path) === 1) {
                return true;
            }
        }

        return false;
    }

    private function isWordPress(): bool
    {
        if (defined('ABSPATH')) {
            return true;
        }
        $root = (string) ($_SERVER['DOCUMENT_ROOT'] ?? '');

        return $root !== '' && (is_file($root . '/wp-login.php') || is_file($root . '/wp-config.php'));
    }
}
