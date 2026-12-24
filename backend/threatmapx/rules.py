"""Signature rules for single HTTP requests.

Every pattern runs on the canonical form from normalize.py, so patterns are lower case and assume
decoded text with single spaces. A rule should need enough structure that ordinary text cannot match:
"union select" is a rule, "select" on its own is not. backend/ml/train.py and lab/ measure how well that works.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    title: str
    severity: int
    pattern: re.Pattern[str]
    where: str = "target"  # target | path | query | user_agent | headers


@dataclass(frozen=True)
class Match:
    rule: Rule
    where: str
    start: int
    end: int
    text: str


def _rule(id: str, category: str, title: str, severity: int, pattern: str, where: str = "target") -> Rule:
    return Rule(id, category, title, severity, re.compile(pattern), where)


_SENSITIVE_FILES = (
    r"/\.(?:env(?:\.[\w.-]+)?|git/(?:config|head|index|logs)|svn/(?:entries|wc\.db)|hg/|aws/credentials"
    r"|ssh/|docker/config\.json|htpasswd|htaccess|ds_store|npmrc|bash_history|vscode/sftp\.json)(?:$|[?/~.])"
    r"|/(?:wp-config\.php(?:\.\w+|~)|wp-config\.(?:bak|old|txt|save)|id_rsa|id_ed25519|credentials\.json"
    r"|docker-compose\.ya?ml|web\.config|phpinfo\.php|server-status|actuator/(?:env|heapdump|gateway)"
    r"|(?:backup|dump|database|db|site|www)\.(?:sql|zip|tar\.gz|tgz|bak|rar|7z)(?:\.gz)?)(?:$|\?)"
)

RULES: tuple[Rule, ...] = (
    # ── SQL injection ──
    _rule("sqli-union", "sqli", "UNION SELECT", 60, r"\bunion\b[\s(]{0,20}(?:all |distinct )?[\s(]{0,20}select\b"),
    _rule("sqli-tautology", "sqli", "Always-true condition", 55,
          r"(?:['\"`)]|\b\d+)\s{0,5}(?:\bor\b|\band\b|\|\||&&)\s{0,5}\(*\s?(?:not )?(['\"`]?)[\w%]{1,30}\1\s?(?:=|<>|!=|<|>|\blike\b)\s?\(?['\"`]?[\w%]{1,30}"),
    _rule("sqli-time", "sqli", "Time-delay function", 60,
          r"\b(?:sleep|pg_sleep|benchmark|dbms_pipe\.receive_message|randomblob)\s?\(\s?['\"\w(]|\bwaitfor delay\b"),
    _rule("sqli-schema", "sqli", "Database schema lookup", 60,
          r"\b(?:information_schema|pg_catalog|sqlite_master|sysobjects|syscolumns|sys\.(?:tables|objects)|all_tables|mysql\.user|msysaccessobjects)\b|@@(?:version|datadir|hostname)\b"),
    _rule("sqli-error", "sqli", "Error-based extraction function", 60,
          r"\b(?:extractvalue|updatexml|ctxsys\.drithsx|utl_inaddr\.get_host|xmltype|json_keys|gtid_subset)\s?\("),
    _rule("sqli-stacked", "sqli", "Second SQL statement", 60,
          r"['\")\d]\s?;\s?(?:drop|insert|update|delete|alter|create|exec|execute|declare|truncate|select|shutdown)\b[ (]"),
    _rule("sqli-subquery", "sqli", "Subquery in a parameter", 55,
          r"\(\s?select\b.{1,200}?(?:\bfrom\b|\bcase when\b|\bchar\(|\bchr\(|\bconcat)|\bcase when\b.{1,100}?\bthen\b.{1,100}?\bend\b"
          r"|\b(?:elt|make_set|i?if|char|chr)\s?\(\s?\d+\s?=\s?\d+"),
    _rule("sqli-comment", "sqli", "Quote followed by a SQL comment", 45,
          r"['\")]\s?(?:;?--[ \-+]{0,3}\w{0,8}(?=$|&)|#$)|\b(?:order|group) by \d{1,3}\s?(?:--|#)|'\s?or\s?''?\s?="),
    # ── Cross-site scripting ──
    _rule("xss-tag", "xss", "Script tag", 50, r"<\s?/?script\b|<\s?(?:iframe|object|embed|svg|math|base|meta|link|xml)\b[^>]{0,200}?(?:=|/|>)"),
    _rule("xss-event", "xss", "JavaScript event handler", 50,
          r"(?:<[a-z!/][^>]{0,200}|['\"][^>]{0,60}\s|/)\bon(?:error|load|click|mouse\w{1,8}|focus\w{0,3}|blur|key\w{1,5}|toggle|pointer\w{1,8}|animation\w{1,9}|begin|start|submit|change|input|scroll)\s?="),
    _rule("xss-uri", "xss", "JavaScript URL", 50, r"(?:=|['\"(])\s?(?:javascript|vbscript|livescript)\s?:|data:text/html"),
    _rule("xss-js", "xss", "JavaScript call", 45,
          r"\bdocument\.(?:cookie|write|location|domain)\b|\b(?:alert|prompt|confirm)\s?[(`]\s?(?:\d|['\"/)]|document|string\.)|\bstring\.fromcharcode\b"),
    # ── Reading files outside the site ──
    _rule("traversal-dots", "path_traversal", "Climbing out of the web folder", 55,
          r"(?:^|[/\\=:;,|'\"(\s])\.{2,}[/\\](?:\.{1,}[/\\])|(?:^|[/\\=])\.\.;/|=\.\.[/\\]|(?:/\.\.){2,}(?:[/\\?]|$)|\.\.[/\\]\.\.[/\\]"),
    _rule("traversal-file", "path_traversal", "Operating system file", 60,
          r"/etc/(?:passwd|shadow|hosts|group|issue|crontab|ssh/|mysql/my\.cnf)|/proc/self/|/var/log/\w|\b(?:win|boot|system)\.ini\b|/windows/(?:system32|win\.ini)|\bwindows\\system32"),
    _rule("lfi-wrapper", "path_traversal", "PHP stream wrapper", 60,
          r"\b(?:php://(?:filter|input|fd|memory|temp)|phar://|zip://|expect://|file:///|data://text)"),
    _rule("rfi-url", "path_traversal", "Remote file include", 50,
          r"[?&](?:\w{0,20}(?:path|dir|include|inc|file|page|root|template|config|lib|skin)\w{0,10}(?:\[\w{0,20}\])?)=(?:https?|ftps?)://[^&]{1,200}(?:\?|\.txt|\.php)\??['\"&]?$", "target"),
    # ── Running commands ──
    _rule("cmdi-shell", "command_injection", "Shell command", 65,
          r"(?:[;|`&\n]|\$\(|\$\{ifs\})\s?(?:/usr)?(?:/s?bin/)?(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|ping|nslookup|ifconfig|ipconfig|netstat|powershell|cmd(?:\.exe)?|chmod|rm|ls|dir|type|sleep|echo|printf|python\d?|perl|php|net user|net localgroup|tasklist|systeminfo)(?:\$\{ifs\}|[ ;|&`)<>]|$)(?![^=&]{0,40}=)"
          r"|=\s?(?:cat|ls|type|dir|rm|nc|wget|curl|ping|bash|sh|chmod|python\d?|perl|php)\s-{0,2}(?:\w{1,10}\s)?[/\\.\-~]|=\s?(?:whoami|ifconfig|ipconfig|uname -a)$"),
    _rule("cmdi-download", "command_injection", "Download and run", 80,
          r"\b(?:wget|curl|fetch|tftp)\b.{1,200}?(?:https?://|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).{0,300}?(?:\||;|&&).{0,50}?\b(?:sh|bash|chmod|python|perl)\b"),
    _rule("cmdi-path", "command_injection", "Shell binary in the request", 65,
          r"/bin/(?:sh|bash|busybox|zsh)\b|\bcmd\.exe\b|/dev/(?:tcp|udp)/"),
    _rule("php-code", "command_injection", "PHP code in the request", 65,
          r"<\?php|<\?=|\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|call_user_func(?:_array)?|base64_decode|phpinfo|die)\(\s?['\"$@)\w]|\ballow_url_include\b|\bauto_prepend_file\b"),
    _rule("template-expression", "command_injection", "Code inside a template expression", 60,
          r"\$\{\s?(?:\d+\s?\*\s?\d+|t\(java|script:|url:|dns:|@)|\{\{.{0,100}?(?:\d+\s?\*\s?'?\d+|config|self\.|request\.|__class__|constructor)|#\{.{0,60}?(?:\d+\s?\*\s?\d+|runtime)|%\{.{0,60}?(?:#context|#_member|multipart/form-data|\d+\s?\*\s?\d+)|\bclass\.module\.classloader\b"),
    _rule("log4shell", "command_injection", "Log4Shell lookup", 80,
          r"\$\{(?:jndi|.{0,30}?\$\{(?:lower|upper|env|::-)|(?:lower|upper|::-|env:)).{0,200}", "headers"),
    _rule("shellshock", "command_injection", "Shellshock", 75, r"\(\)\s?\{\s?[:\w][^}]{0,20};?\s?\}\s?;", "headers"),
    _rule("shell-ifs", "command_injection", "Shell variable used as a space", 65, r"\$\{?ifs\b|\$\((?:echo|expr|printf|cat|id|whoami)\b"),
    _rule("header-injection", "command_injection", "Extra HTTP header smuggled in", 50,
          r"\n(?:set-cookie|location|content-type|content-length|x-[\w-]{1,30}) ?:"),
    # ── Known exploit URLs ──
    _rule("exploit-url", "known_exploit", "URL of a known vulnerability", 60,
          r"/vendor/phpunit/|/eval-stdin\.php|/cgi-bin/luci|/boaform/|/gponform/|/hnap1|/_ignition/execute-solution"
          r"|/solr/admin/|/manager/(?:html|text)(?:$|\?)|/owa/auth/x\.js|/autodiscover/autodiscover\.json\?@|/geoserver/web"
          r"|/remote/fgt_lang|/goform/|/setup\.cgi\?|/thinkphp|\bthink\\app\b|invokefunction&function=|/console/css/%252e|/struts2?-"),
    _rule("web-shell", "known_exploit", "Web shell file name", 60,
          r"/(?:c99|r57|wso\d?|b374k|alfa(?:cgiapi)?|shell\d?|cmd|webshell|adminer-?[\d.]*|mini)\.(?:php\d?|phtml|jsp|aspx?)(?:$|\?)"),
    # ── Looking for secrets and admin pages ──
    _rule("secret-file", "sensitive_file", "File that should never be public", 35, _SENSITIVE_FILES),
    _rule("admin-panel", "recon", "Admin page probe", 15,
          r"/(?:phpmyadmin|pma|myadmin|mysqladmin|phppgadmin|adminer|dbadmin)(?:[\d.\-]*)(?:/|$|\?)|/wp-(?:login\.php|admin/)|/xmlrpc\.php|/administrator/", "path"),
    # ── Scanning tools that announce themselves ──
    _rule("scanner-tool", "scanner", "Known scanning tool", 35,
          r"\b(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb|ffuf|feroxbuster|wpscan|acunetix|nessus|openvas|w3af|havij|arachni|whatweb|jorgee|zmeu|morfeus|hydra|wfuzz|commix|xsstrike|burp(?:suite|collaborator)|netsparker|qualys|l9explore|l9tcpid)\b", "user_agent"),
)


def match(target: str, user_agent: str = "", referer: str = "") -> list[Match]:
    """All rules hit by one canonicalised request."""
    path = target.partition("?")[0]
    found: list[Match] = []
    for rule in RULES:
        if rule.where == "user_agent":
            places = (("user_agent", user_agent),)
        elif rule.where == "headers":
            places = (("target", target), ("user_agent", user_agent), ("referer", referer))
        elif rule.where == "path":
            places = (("target", path),)
        else:
            places = (("target", target),)
        for where, text in places:
            hit = rule.pattern.search(text)
            if hit:
                found.append(Match(rule, where, hit.start(), hit.end(), hit.group(0)[:200]))
                break
    return found
