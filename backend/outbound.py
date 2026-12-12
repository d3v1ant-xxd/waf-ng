"""Response-side protection: data-leakage inspection (CRS 95x), header hardening, cookie isolation."""
import re

OUT_RULES = [
    ("951100", "SQL error message leaked", "critical", r"(you have an error in your sql syntax|sqlstate\[|ora-\d{5}|pg_query\(\)|unclosed quotation mark|mysql_fetch_|syntax error at or near|sqlite3?\.operationalerror)"),
    ("951110", "SQL query disclosed in response", "warning", r"select \* from \w+ where"),
    ("950130", "OS file contents leaked (/etc/passwd)", "critical", r"root:x:0:0:"),
    ("954100", "Command output leaked (uid/gid)", "critical", r"uid=\d+\([\w-]+\) gid=\d+"),
    ("953100", "PHP error disclosure", "error", r"(fatal error|parse error|warning)</?b?>?:.{0,120} on line \d+"),
    ("952100", "Stack trace disclosure", "error", r"(traceback \(most recent call last\)|exception in thread \"|\bat java\.|at system\.\w+\.)"),
    ("950140", "Directory listing exposed", "warning", r"<title>\s*index of /"),
    ("950150", "Private key material leaked", "critical", r"-----begin (rsa |ec |openssh )?private key-----"),
]
OUT_COMPILED = [(i, n, s, re.compile(rx, re.I | re.S)) for i, n, s, rx in OUT_RULES]
SEV = {"critical": 5, "error": 4, "warning": 3, "notice": 2}
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/javascript", "application/x-ndjson")
STRIP_HEADERS = {"server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime"}
HARDEN = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
}


def inspect_response(status: int, content_type: str, body: bytes) -> list[dict]:
    hits = []
    if status >= 500:
        hits.append({"id": "950100", "module": "outbound", "name": f"Application returned {status}", "severity": "notice", "score": 2.0,
                     "matched": str(status), "location": "RESPONSE_STATUS"})
    if not content_type or not content_type.lower().startswith(TEXT_TYPES):
        return hits
    text = body[:262144].decode("utf-8", "replace")
    for rid, name, sev, rx in OUT_COMPILED:
        m = rx.search(text)
        if m:
            hits.append({"id": rid, "module": "outbound", "name": name, "severity": sev, "score": float(SEV[sev]),
                         "matched": m.group(0)[:160], "location": "RESPONSE_BODY"})
    return hits


def rewrite_set_cookie(value: str, base: str) -> str:
    """Scope an upstream cookie to its own site prefix and drop any Domain attribute."""
    parts = [p.strip() for p in value.split(";")]
    out, path = [parts[0]], "/"
    for p in parts[1:]:
        low = p.lower()
        if low.startswith("domain="):
            continue
        if low.startswith("path="):
            path = p[5:] or "/"
            continue
        out.append(p)
    out.append(f"Path={base.rstrip('/')}{path if path.startswith('/') else '/' + path}")
    return "; ".join(out)


def strip_cookie(cookie_header: str, name: str) -> str:
    return "; ".join(c for c in (x.strip() for x in cookie_header.split(";")) if c and not c.startswith(name + "="))
