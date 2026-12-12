"""WAF Lab detection engine: normalisation, rule modules, anomaly scoring (OWASP CRS style)."""
import html
import ipaddress
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote_plus, parse_qsl

import httpx

SEVERITY_SCORE = {"critical": 5, "error": 4, "warning": 3, "notice": 2}

MODULES = {
    "sqli": "SQL injection",
    "xss": "Cross-site scripting (XSS)",
    "traversal": "Path traversal / file inclusion",
    "cmdi": "Command injection",
    "ratelimit": "Rate limiting",
    "bot": "Bad bot / scanner detection",
    "iplists": "IP & country lists",
    "protocol": "HTTP protocol enforcement",
    "injection": "Code, template, Log4Shell, XXE & NoSQL injection",
    "custom": "Custom rules (virtual patches)",
}

EXPLAIN = {
    "sqli": "The input contains SQL syntax. If the app pastes this text into a database query, the attacker can change the query's logic: log in without a password, dump other tables or slow the database down.",
    "xss": "The input contains HTML or JavaScript. If the page echoes it back unescaped, the browser runs the attacker's script in the victim's session (cookie theft, fake forms, account takeover).",
    "traversal": "The input tries to walk out of the web folder (../) or name sensitive system files. A vulnerable file viewer would hand over server files such as /etc/passwd or config secrets.",
    "cmdi": "The input chains shell operators (; | && `$()`) with system commands. If the app passes it to a shell, the attacker runs their own commands on the server.",
    "ratelimit": "This IP sent more requests than the allowed rate. Typical of brute force, scraping, fuzzing or a small denial-of-service attempt.",
    "bot": "The client identifies as (or looks like) an automated scanner or attack tool rather than a normal browser.",
    "iplists": "The request matched an IP or country policy you configured (block list or country rule).",
    "protocol": "The request breaks HTTP rules a normal browser follows: a forbidden method, oversized body or headers, too many parameters, smuggling-style headers, control characters or a request for a sensitive file type. Attackers bend the protocol to confuse parsers and slip payloads past filters.",
    "injection": "The input carries code meant for a server-side interpreter: Log4Shell JNDI lookups, template expressions ({{7*7}}), XML external entities, PHP code or MongoDB operators. If the app evaluates it, the attacker runs code or bypasses queries.",
    "custom": "One of your own custom rules (virtual patches) matched this request.",
    "outbound": "The RESPONSE leaked something it shouldn't: database errors, system files, command output or stack traces. This is evidence that an attack worked, and an enforcing WAF stops the response before it leaves.",
    "jail": "This IP is in jail because it touched a honeypot or exceeded the rate limit earlier. An enforcing WAF refuses everything it sends until the jail time runs out.",
    "honeypot": "The client requested a decoy path that no real user ever visits. That's a strong signal of reconnaissance: scanners and attackers probing for admin panels, secrets and backups.",
}

# (module, id, name, severity, paranoia, regex)
RULES = [
    ("sqli", "942100", "SQL tautology (quote + OR/AND comparison)", "critical", 1, r"['\"`)]\s*(?:or|and|\|\||&&)\s+['\"`(]?[\w@]+['\"`)]?\s*(?:=|<>|!=|<|>|like\b|is\b)"),
    ("sqli", "942110", "Numeric tautology (OR 1=1)", "critical", 1, r"\b(?:or|and)\s+(\d+)\s*=\s*\1\b"),
    ("sqli", "942190", "UNION-based SQL injection", "critical", 1, r"\bunion(?:\s+all|\s+distinct)?\s+select\b"),
    ("sqli", "942160", "Time-based blind SQL injection", "critical", 1, r"\b(?:sleep\s*\(\s*\d|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay\s+')"),
    ("sqli", "942200", "Stacked SQL query", "critical", 1, r";\s*(?:drop|insert|update|delete|create|alter|truncate|exec)\b"),
    ("sqli", "942440", "SQL comment after quote", "critical", 1, r"['\"`]\s*(?:--|#|/\*|;\s*--)"),
    ("sqli", "942140", "Database schema probing", "error", 1, r"\b(?:information_schema|sysobjects|pg_catalog|sqlite_master|mysql\.user)\b"),
    ("sqli", "942430", "Many SQL special characters", "warning", 2, r"(?:[\'\"`;()#].*?){6,}"),
    ("sqli", "942330", "SQL keyword pair (select ... from)", "notice", 3, r"\bselect\b.{1,80}\bfrom\b"),
    ("xss", "941110", "Script tag", "critical", 1, r"<\s*script[\s>/]"),
    ("xss", "941160", "HTML event handler", "critical", 1, r"\bon(?:error|load|click|mouseover|focus|blur|submit|toggle|animationstart|pointer\w+|mouseenter)\s*="),
    ("xss", "941170", "javascript:/vbscript: URI", "critical", 1, r"(?:javascript|vbscript|livescript)\s*:"),
    ("xss", "941200", "JavaScript sink or DOM access", "error", 1, r"(?:document\.(?:cookie|domain|location|write)|window\.location|alert\s*\(|prompt\s*\(|confirm\s*\(|eval\s*\(|fromcharcode)"),
    ("xss", "941180", "Risky HTML tag", "warning", 2, r"<\s*(?:iframe|svg|object|embed|img|body|details|math|base|link|meta)\b"),
    ("xss", "941320", "Any HTML tag in input", "notice", 3, r"<\s*[a-z][a-z0-9]*[\s>/]"),
    ("traversal", "930100", "Directory traversal (../)", "critical", 1, r"(?:\.\.[/\\]){1,}"),
    ("traversal", "930120", "OS sensitive file access", "critical", 1, r"(?:etc/(?:passwd|shadow|hosts|group)|win\.ini|boot\.ini|proc/self/environ|\.ssh/id_rsa|web\.config|\.htpasswd)"),
    ("traversal", "931100", "Remote/stream file inclusion", "critical", 1, r"\b(?:php|file|expect|zip|phar|data|gopher)://"),
    ("traversal", "931110", "Absolute URL in parameter (possible RFI)", "notice", 2, r"^(?:https?|ftp)://"),
    ("cmdi", "932100", "Shell operator followed by a command", "critical", 1, r"(?:;|\|\|?|&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|python\d?|perl|php|ruby|ping|nslookup|rm|chmod|echo|powershell|cmd|telnet|ifconfig|ps|env)\b"),
    ("cmdi", "932130", "Shell expansion ($(...), backticks, ${IFS})", "error", 1, r"(?:\$\{ifs\}|\$\([^)]*\)|`[^`]+`)"),
    ("cmdi", "932160", "Unix/Windows shell binary path", "critical", 1, r"(?:/bin/(?:ba|z|da)?sh\b|/usr/bin/\w+|cmd\.exe|powershell\.exe)"),
    ("cmdi", "932150", "Bare shell metacharacter", "notice", 3, r"[;|&`]"),
    ("injection", "944150", "Log4Shell JNDI lookup", "critical", 1, r"\$\{(?:[^}]{0,20}:)?(?:j|\$\{[^}]*\})(?:n|\$\{[^}]*\})(?:d|\$\{[^}]*\})(?:i|\$\{[^}]*\})|\$\{jndi:"),
    ("injection", "934100", "Server-side template injection", "error", 1, r"(?:\{\{.{0,40}\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}|<%=.{0,40}%>|\{%.{0,40}%\})"),
    ("injection", "933100", "PHP code injection", "critical", 1, r"(?:<\?php|<\?=|\b(?:system|passthru|shell_exec|proc_open|popen|assert)\s*\(|base64_decode\s*\()"),
    ("injection", "944100", "XML external entity (XXE)", "critical", 1, r"<!(?:doctype|entity)[^>]{0,200}(?:system|public)\b"),
    ("injection", "942290", "NoSQL / MongoDB operator injection", "error", 1, r"(?:\[\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin)\]|[\"']?\$(?:where|ne|gt|regex|expr)[\"']?\s*:)"),
    ("injection", "944210", "Java serialized object", "error", 2, r"(?:ro0ab|aced0005)"),
    ("injection", "944130", "Expression language / OGNL", "warning", 2, r"(?:#_memberaccess|@java\.lang|\.getruntime\(\)|t\(java\.lang)"),
]
COMPILED = [(m, i, n, s, p, re.compile(rx, re.I | re.S)) for m, i, n, s, p, rx in RULES]

SCANNER_TOOLS = ["sqlmap", "nikto", "nmap", "gobuster", "dirbuster", "dirb", "wpscan", "burp", "masscan", "zgrab",
                 "nuclei", "ffuf", "acunetix", "nessus", "openvas", "hydra", "wfuzz", "feroxbuster", "zap", "arachni", "commix", "whatweb"]
SCANNER_RX = re.compile(r"\b(" + "|".join(SCANNER_TOOLS) + r")\b", re.I)
CLIENT_RX = re.compile(r"(python-requests|python-urllib|curl/|wget/|go-http-client|libwww-perl|okhttp|aiohttp|httpclient|java/)", re.I)
OAST_RX = re.compile(r"(burpcollaborator\.net|oastify\.com|interact\.sh|oast\.(?:pro|live|site|online|fun|me))", re.I)

RULE_CATALOG = [{"module": m, "id": i, "name": n, "severity": s, "paranoia": p, "pattern": rx} for m, i, n, s, p, rx in RULES] + [
    {"module": "bot", "id": "913100", "name": "Known scanner / attack tool user-agent", "severity": "critical", "paranoia": 1, "pattern": SCANNER_RX.pattern},
    {"module": "bot", "id": "913110", "name": "Out-of-band (OAST) callback domain", "severity": "critical", "paranoia": 1, "pattern": OAST_RX.pattern},
    {"module": "bot", "id": "920320", "name": "Missing User-Agent header", "severity": "notice", "paranoia": 1, "pattern": "(header absent)"},
    {"module": "bot", "id": "913101", "name": "Scripting HTTP client user-agent", "severity": "notice", "paranoia": 2, "pattern": CLIENT_RX.pattern},
    {"module": "bot", "id": "920300", "name": "Missing Accept header", "severity": "notice", "paranoia": 2, "pattern": "(header absent)"},
    {"module": "ratelimit", "id": "912100", "name": "Request rate exceeded (would ban)", "severity": "critical", "paranoia": 1, "pattern": "> limit / window per IP"},
    {"module": "iplists", "id": "910100", "name": "Source IP on block list", "severity": "critical", "paranoia": 1, "pattern": "ip_block"},
    {"module": "iplists", "id": "910110", "name": "Source country blocked", "severity": "critical", "paranoia": 1, "pattern": "country_block"},
    {"module": "honeypot", "id": "990100", "name": "Honeypot decoy path requested", "severity": "critical", "paranoia": 1, "pattern": "honeypot paths"},
    {"module": "jail", "id": "910200", "name": "Source IP is jailed", "severity": "critical", "paranoia": 1, "pattern": "active jail entry"},
]

PROTOCOL_RULES = [
    {"module": "protocol", "id": "920100", "name": "HTTP method not allowed", "severity": "critical", "paranoia": 1, "pattern": "method not in allowed list"},
    {"module": "protocol", "id": "920400", "name": "Request body too large", "severity": "critical", "paranoia": 1, "pattern": "body > max_body_kb"},
    {"module": "protocol", "id": "920380", "name": "Too many arguments", "severity": "error", "paranoia": 1, "pattern": "args > max_args"},
    {"module": "protocol", "id": "920230", "name": "Headers too large / too many", "severity": "error", "paranoia": 1, "pattern": "header bytes > max_header_bytes or > 100 headers"},
    {"module": "protocol", "id": "921110", "name": "Request smuggling (Content-Length + Transfer-Encoding)", "severity": "critical", "paranoia": 1, "pattern": "both headers present / non-chunked TE"},
    {"module": "protocol", "id": "921130", "name": "CRLF / response splitting", "severity": "critical", "paranoia": 1, "pattern": r"%0d%0a or \r\n in args"},
    {"module": "protocol", "id": "920270", "name": "Null byte / control characters", "severity": "critical", "paranoia": 1, "pattern": r"\x00-\x08 in path or args"},
    {"module": "protocol", "id": "920440", "name": "Restricted file extension", "severity": "error", "paranoia": 1, "pattern": "path ends with a restricted extension"},
    {"module": "protocol", "id": "920450", "name": "Restricted header (httpoxy / URL override)", "severity": "error", "paranoia": 1, "pattern": "Proxy, X-Original-URL, X-Rewrite-URL"},
    {"module": "protocol", "id": "920420", "name": "Content-Type not allowed", "severity": "warning", "paranoia": 2, "pattern": "body content-type not in allowed list"},
]

RULE_CATALOG += PROTOCOL_RULES

DEFAULT_HONEYPOTS = ["/admin", "/wp-login.php", "/phpmyadmin", "/.env", "/.git/config", "/backup.sql", "/api/v1/users"]


def default_settings() -> dict:
    return {
        "threshold": 5,
        "modules": {m: {"enabled": True, "paranoia": 1, "weight": 1.0, "enforce": True} for m in MODULES},
        "rate_limit": {"limit": 60, "window": 60},
        "ip_allow": [],
        "ip_block": [],
        "country_block": [],
        "honeypots": {"enabled": True, "paths": list(DEFAULT_HONEYPOTS)},
        "mode": "detect",
        "jail": {"enabled": True, "minutes": 15, "on_honeypot": True, "on_ratelimit": True, "tarpit_seconds": 2},
        "outbound": {"enabled": True, "threshold": 4},
        "protocol": {"allowed_methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], "max_body_kb": 1024,
                     "max_args": 255, "max_header_bytes": 8192,
                     "restricted_extensions": [".bak", ".old", ".sql", ".ini", ".log", ".swp", ".conf", ".config", ".backup", ".db", ".pem", ".key"],
                     "allowed_content_types": ["application/x-www-form-urlencoded", "multipart/form-data", "application/json", "text/plain", "text/xml", "application/xml"]},
        "harden_headers": True,
        "custom_rules": [],
    }


@dataclass
class WafRequest:
    method: str
    path: str
    query_string: str
    headers: dict
    body: str
    client_ip: str
    form: dict = field(default_factory=dict)
    json_args: dict = field(default_factory=dict)


def normalize(value: str) -> str:
    out = value or ""
    for _ in range(3):
        decoded = unquote_plus(out)
        if decoded == out:
            break
        out = decoded
    out = html.unescape(out).replace("\x00", "")
    out = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", out, flags=re.S)
    out = re.sub(r"/\*.*?\*/", " ", out, flags=re.S)
    return re.sub(r"\s+", " ", out.lower())


def ip_in(ip: str, entries: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for e in entries:
        try:
            if addr in ipaddress.ip_network(e.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


_geo_cache: dict = {}


async def geo_lookup(ip: str) -> tuple[str, str]:
    if not is_public_ip(ip):
        return "ZZ", "Private / reserved"
    if ip in _geo_cache:
        return _geo_cache[ip]
    result = ("??", "Unknown")
    try:
        async with httpx.AsyncClient(timeout=2.0) as c:
            r = await c.get(f"http://ip-api.com/json/{ip}?fields=status,countryCode,country")
            d = r.json()
            if d.get("status") == "success":
                result = (d["countryCode"], d["country"])
    except Exception:
        pass
    _geo_cache[ip] = result
    return result


_rate: dict = defaultdict(deque)


def rate_count(key: str, window: int) -> int:
    now = time.monotonic()
    q = _rate[key]
    q.append(now)
    while q and q[0] < now - window:
        q.popleft()
    return len(q)


def inspection_targets(req: WafRequest) -> list[tuple[str, str]]:
    targets = [("REQUEST_PATH", req.path)]
    for k, v in parse_qsl(req.query_string, keep_blank_values=True):
        targets.append((f"ARGS_NAMES:{k}", k))
        targets.append((f"ARGS:{k}", v))
    if req.form:
        for k, v in req.form.items():
            targets.append((f"ARGS_NAMES:{k}", k))
            targets.append((f"ARGS_POST:{k}", str(v)))
    elif req.json_args:
        for k, v in req.json_args.items():
            targets.append((f"ARGS_JSON:{k}", str(v)))
        targets.append(("REQUEST_BODY", req.body[:8192]))
    elif req.body:
        targets.append(("REQUEST_BODY", req.body[:8192]))
    for h in ("user-agent", "referer", "cookie", "x-forwarded-host"):
        if req.headers.get(h):
            targets.append((f"REQUEST_HEADERS:{h}", req.headers[h]))
    return targets


def _hit(module, rid, name, severity, weight, matched, location):
    return {"id": rid, "module": module, "name": name, "severity": severity,
            "score": round(SEVERITY_SCORE[severity] * weight, 1), "matched": matched[:160], "location": location}


def evaluate(req: WafRequest, settings: dict, site_slug: str, country: str) -> dict:
    mods = settings["modules"]
    hits, seen, tools = [], set(), set()

    def on(m):
        return mods.get(m, {}).get("enabled", True)

    allowlisted = ip_in(req.client_ip, settings.get("ip_allow", []))
    if not allowlisted:
        for loc, raw in inspection_targets(req):
            norm = normalize(raw)
            for module, rid, name, sev, pl, rx in COMPILED:
                if rid in seen or not on(module) or pl > mods[module]["paranoia"]:
                    continue
                if module == "traversal" and rid == "931110" and not loc.startswith("ARGS"):
                    continue
                m = rx.search(norm)
                if m:
                    seen.add(rid)
                    hits.append(_hit(module, rid, name, sev, mods[module]["weight"], m.group(0), loc))

        if on("bot"):
            w, pl = mods["bot"]["weight"], mods["bot"]["paranoia"]
            ua = req.headers.get("user-agent", "")
            for m in SCANNER_RX.finditer(ua):
                tools.add(m.group(1).lower())
            if tools:
                hits.append(_hit("bot", "913100", "Known scanner / attack tool user-agent", "critical", w, ua, "REQUEST_HEADERS:user-agent"))
            blob = " ".join(f"{k}: {v}" for k, v in req.headers.items()) + " " + req.query_string + " " + (req.body or "")[:4096]
            oast = OAST_RX.search(blob)
            if oast:
                tools.add("burp")
                hits.append(_hit("bot", "913110", "Out-of-band (OAST) callback domain", "critical", w, oast.group(0), "REQUEST"))
            if not ua.strip():
                hits.append(_hit("bot", "920320", "Missing User-Agent header", "notice", w, "(none)", "REQUEST_HEADERS:user-agent"))
            elif pl >= 2 and CLIENT_RX.search(ua):
                hits.append(_hit("bot", "913101", "Scripting HTTP client user-agent", "notice", w, CLIENT_RX.search(ua).group(0), "REQUEST_HEADERS:user-agent"))
            if pl >= 2 and not req.headers.get("accept"):
                hits.append(_hit("bot", "920300", "Missing Accept header", "notice", w, "(none)", "REQUEST_HEADERS:accept"))

        if on("iplists"):
            w = mods["iplists"]["weight"]
            if ip_in(req.client_ip, settings.get("ip_block", [])):
                hits.append(_hit("iplists", "910100", "Source IP on block list", "critical", w, req.client_ip, "REMOTE_ADDR"))
            blocked = [c.upper() for c in settings.get("country_block", [])]
            if country and country.upper() in blocked:
                hits.append(_hit("iplists", "910110", "Source country blocked", "critical", w, country, "GEO:COUNTRY_CODE"))

        if on("protocol"):
            hits.extend(protocol_checks(req, settings["protocol"], mods["protocol"]))
        hits.extend(custom_checks(req, settings.get("custom_rules", [])))

    rate = None
    if on("ratelimit"):
        rl = settings["rate_limit"]
        count = rate_count(f"{site_slug}|{req.client_ip}", int(rl["window"]))
        rate = {"count": count, "limit": rl["limit"], "window": rl["window"]}
        if count > int(rl["limit"]) and not allowlisted:
            hits.append(_hit("ratelimit", "912100", "Request rate exceeded (would ban)", "critical", mods["ratelimit"]["weight"],
                             f"{count} req / {rl['window']}s (limit {rl['limit']})", "REMOTE_ADDR"))

    score = round(sum(h["score"] for h in hits), 1)
    threshold = settings["threshold"]
    verdict = "would_block" if score >= threshold else ("suspicious" if score > 0 else "clean")
    return {"rules": hits, "score": score, "threshold": threshold, "verdict": verdict,
            "enforced_score": enforced_score(hits, mods),
            "tools": sorted(tools), "allowlisted": allowlisted, "rate": rate,
            "modules": sorted({h["module"] for h in hits})}


def honeypot_match(path: str, settings: dict) -> str | None:
    hp = settings.get("honeypots", {})
    if not hp.get("enabled"):
        return None
    p = normalize(path).rstrip("/") or "/"
    for decoy in hp.get("paths", []):
        d = decoy.lower().rstrip("/")
        if d and (p == d or p.startswith(d + "/")):
            return decoy
    return None


def enforced_score(hits: list, mods: dict) -> float:
    return round(sum(h["score"] for h in hits if mods.get(h["module"], {}).get("enforce", True)), 1)


CTRL_RX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
CRLF_RX = re.compile(r"(?:%0d|%0a|\r|\n)", re.I)
RESTRICTED_HEADERS = ("proxy", "x-original-url", "x-rewrite-url")


def protocol_checks(req: WafRequest, cfg: dict, mod: dict) -> list:
    w, pl, hits = mod["weight"], mod["paranoia"], []
    h = req.headers
    if req.method.upper() not in [m.upper() for m in cfg["allowed_methods"]]:
        hits.append(_hit("protocol", "920100", "HTTP method not allowed", "critical", w, req.method, "REQUEST_METHOD"))
    if len((req.body or "").encode()) > int(cfg["max_body_kb"]) * 1024:
        hits.append(_hit("protocol", "920400", "Request body too large", "critical", w, f"{len(req.body.encode()) // 1024} KB", "REQUEST_BODY"))
    nargs = len(parse_qsl(req.query_string, keep_blank_values=True)) + len(req.form) + len(req.json_args)
    if nargs > int(cfg["max_args"]):
        hits.append(_hit("protocol", "920380", "Too many arguments", "error", w, f"{nargs} args", "ARGS"))
    hbytes = sum(len(k) + len(v) for k, v in h.items())
    if hbytes > int(cfg["max_header_bytes"]) or len(h) > 100:
        hits.append(_hit("protocol", "920230", "Headers too large / too many", "error", w, f"{len(h)} headers, {hbytes} bytes", "REQUEST_HEADERS"))
    te = h.get("transfer-encoding", "")
    if (te and h.get("content-length")) or (te and te.strip().lower() != "chunked"):
        hits.append(_hit("protocol", "921110", "Request smuggling (Content-Length + Transfer-Encoding)", "critical", w, f"TE={te}", "REQUEST_HEADERS:transfer-encoding"))
    raw_args = [req.path, req.query_string] + [str(v) for v in req.form.values()]
    for v in raw_args:
        if CRLF_RX.search(v) and re.search(r"(?:%0d|%0a|\r|\n)\s*[\w-]+\s*:", unquote_plus(v) if "%" in v else v, re.I):
            hits.append(_hit("protocol", "921130", "CRLF / response splitting", "critical", w, CRLF_RX.search(v).group(0), "ARGS"))
            break
    for v in [req.path] + [unquote_plus(x) for x in req.query_string.split("&")]:
        if CTRL_RX.search(v.replace("\t", "")):
            hits.append(_hit("protocol", "920270", "Null byte / control characters", "critical", w, repr(CTRL_RX.search(v).group(0)), "ARGS"))
            break
    low_path = req.path.lower().split("?")[0]
    ext = next((e for e in cfg["restricted_extensions"] if low_path.endswith(e.lower())), None)
    if ext:
        hits.append(_hit("protocol", "920440", "Restricted file extension", "error", w, ext, "REQUEST_FILENAME"))
    bad = next((x for x in RESTRICTED_HEADERS if x in h), None)
    if bad:
        hits.append(_hit("protocol", "920450", "Restricted header (httpoxy / URL override)", "error", w, bad, f"REQUEST_HEADERS:{bad}"))
    ctype = h.get("content-type", "").split(";")[0].strip().lower()
    if pl >= 2 and req.body and ctype and ctype not in [c.lower() for c in cfg["allowed_content_types"]]:
        hits.append(_hit("protocol", "920420", "Content-Type not allowed", "warning", w, ctype, "REQUEST_HEADERS:content-type"))
    return hits


_custom_cache: dict = {}


def compile_custom(pattern: str):
    if pattern not in _custom_cache:
        _custom_cache[pattern] = re.compile(pattern, re.I | re.S)
    return _custom_cache[pattern]


def custom_checks(req: WafRequest, rules: list) -> list:
    hits = []
    targets = inspection_targets(req)
    for r in rules:
        if not r.get("enabled", True):
            continue
        rx = compile_custom(r["pattern"])
        for loc, raw in targets:
            scope = r.get("target", "any")
            if scope != "any" and not (
                (scope == "path" and loc == "REQUEST_PATH") or (scope == "args" and loc.startswith("ARGS")) or
                (scope == "headers" and loc.startswith("REQUEST_HEADERS")) or (scope == "body" and loc in ("REQUEST_BODY",) or loc.startswith("ARGS_POST") or loc.startswith("ARGS_JSON"))):
                continue
            m = rx.search(normalize(raw))
            if m:
                hits.append(_hit("custom", r["id"], r["name"], r["severity"], 1.0, m.group(0), loc))
                break
    return hits


def flatten_json(obj, prefix="", out=None, depth=0) -> dict:
    out = {} if out is None else out
    if depth > 8 or len(out) > 500:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.startswith("$"):
                out[f"{prefix}.{k}#key" if prefix else f"{k}#key"] = f"{k}:"
            flatten_json(v, f"{prefix}.{k}" if prefix else str(k), out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            flatten_json(v, f"{prefix}[{i}]", out, depth + 1)
    else:
        out[prefix or "$"] = obj
    return out
