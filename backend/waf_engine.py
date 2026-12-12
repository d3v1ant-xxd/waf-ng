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
}

EXPLAIN = {
    "sqli": "The input contains SQL syntax. If the app pastes this text into a database query, the attacker can change the query's logic: log in without a password, dump other tables or slow the database down.",
    "xss": "The input contains HTML or JavaScript. If the page echoes it back unescaped, the browser runs the attacker's script in the victim's session (cookie theft, fake forms, account takeover).",
    "traversal": "The input tries to walk out of the web folder (../) or name sensitive system files. A vulnerable file viewer would hand over server files such as /etc/passwd or config secrets.",
    "cmdi": "The input chains shell operators (; | && `$()`) with system commands. If the app passes it to a shell, the attacker runs their own commands on the server.",
    "ratelimit": "This IP sent more requests than the allowed rate. Typical of brute force, scraping, fuzzing or a small denial-of-service attempt.",
    "bot": "The client identifies as (or looks like) an automated scanner or attack tool rather than a normal browser.",
    "iplists": "The request matched an IP or country policy you configured (block list or country rule).",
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
]

DEFAULT_HONEYPOTS = ["/admin", "/wp-login.php", "/phpmyadmin", "/.env", "/.git/config", "/backup.sql", "/api/v1/users"]


def default_settings() -> dict:
    return {
        "threshold": 5,
        "modules": {m: {"enabled": True, "paranoia": 1, "weight": 1.0} for m in MODULES},
        "rate_limit": {"limit": 60, "window": 60},
        "ip_allow": [],
        "ip_block": [],
        "country_block": [],
        "honeypots": {"enabled": True, "paths": list(DEFAULT_HONEYPOTS)},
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


def normalize(value: str) -> str:
    out = value or ""
    for _ in range(3):
        decoded = unquote_plus(out)
        if decoded == out:
            break
        out = decoded
    out = html.unescape(out).replace("\x00", "")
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
            targets.append((f"ARGS_POST:{k}", str(v)))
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
