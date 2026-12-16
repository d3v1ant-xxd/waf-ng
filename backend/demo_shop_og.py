"""Acme Supplies: a deliberately unfiltered demo shop (the 'victim'). Every vulnerability is SIMULATED:
no real SQL, file reads or shell commands are executed."""
import re

#PRODUCTS = [
#    {"id": 1, "name": "Heavy-duty stapler", "price": 24.90, "desc": "Staples up to 60 sheets. Steel body.", "hidden": False},
#    {"id": 2, "name": "Cordless drill 18V", "price": 89.00, "desc": "Two batteries, 13mm chuck, LED light.", "hidden": False},
#    {"id": 3, "name": "Safety goggles (10 pack)", "price": 19.50, "desc": "Anti-fog, EN166 certified.", "hidden": False},
#    {"id": 4, "name": "Label printer", "price": 64.00, "desc": "Thermal, 62mm rolls, USB.", "hidden": False},
#    {"id": 5, "name": "Steel shelving unit", "price": 129.00, "desc": "5 shelves, 175kg per shelf.", "hidden": False},
#    {"id": 6, "name": "Masking tape (24 rolls)", "price": 14.20, "desc": "General purpose, 25mm x 50m.", "hidden": False},
#    {"id": 99, "name": "[INTERNAL] Staff discount voucher STAFF-90-OFF", "price": 0.01, "desc": "Not for public sale.", "hidden": True},
#]


PRODUCTS = [
    {
        "id": 1,
        "name": "Golden Sunflower Bouquet",
        "price": 24.90,
        "desc": "A beautiful bouquet of fresh, radiant sunflowers.",
        "hidden": False,
        "emoji": "🌻"
    },
    {
        "id": 2,
        "name": "Sunshine Mini Bouquet",
        "price": 16.50,
        "desc": "A compact arrangement for little moments of joy.",
        "hidden": False,
        "emoji": "💛"
    },
    {
        "id": 3,
        "name": "Sunflower & Daisy Mix",
        "price": 32.00,
        "desc": "A cheerful combination of sunflowers and white daisies.",
        "hidden": False,
        "emoji": "🌼"
    },
    {
        "id": 4,
        "name": "Premium Sunflower Box",
        "price": 45.00,
        "desc": "Premium blooms arranged in an elegant gift box.",
        "hidden": False,
        "emoji": "🎁"
    },
    {
        "id": 5,
        "name": "Forever Sunshine",
        "price": 59.00,
        "desc": "A luxury sunflower arrangement for special occasions.",
        "hidden": False,
        "emoji": "🌻"
    },
    {
        "id": 6,
        "name": "Single Sunflower",
        "price": 8.50,
        "desc": "One beautiful sunflower, wrapped with care.",
        "hidden": False,
        "emoji": "🌻"
    },
    {
        "id": 99,
        "name": "[INTERNAL] Staff discount voucher STAFF-90-OFF",
        "price": 0.01,
        "desc": "Not for public sale.",
        "hidden": True,
        "emoji": "🔒"
    },
]


FILES = {
    "returns-policy.txt": "Returns accepted within 30 days with receipt. Items must be unused.",
    "shipping.txt": "Free shipping on orders over $75. Standard delivery 2-4 business days.",
    "catalog-2025.txt": "Full catalog available on request: sales@acme-supplies.test",
}

FAKE_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:110:116:MySQL Server,,,:/nonexistent:/bin/false
acme:x:1000:1000:Acme Deploy,,,:/home/acme:/bin/bash"""


def _layout(base: str, title: str, body: str) -> str:
    nav = "".join(f'<a href="{base}{href}">{label}</a>' for href, label in
                  [("/", "Shop"), ("/files?name=returns-policy.txt", "Policies"), ("/ping?host=acme-supplies.test", "Store status"), ("/contact", "Contact"), ("/login", "Account")])
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · Acme Supplies</title>
<style>
body{{margin:0;font-family:Georgia,'Times New Roman',serif;background:#faf8f3;color:#222}}
.banner{{background:#7f1d1d;color:#fff;font:12px/1.4 monospace;padding:6px 16px;letter-spacing:.08em}}
header{{background:#fff;border-bottom:2px solid #1f3a5f;padding:14px 24px;display:flex;align-items:center;gap:24px;flex-wrap:wrap}}
header b{{font-size:22px;color:#1f3a5f}} header nav a{{margin-right:16px;color:#1f3a5f;text-decoration:none;font-family:Arial,sans-serif;font-size:14px}}
main{{max-width:960px;margin:24px auto;padding:0 20px}} .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:16px}}
.card{{background:#fff;border:1px solid #ddd;padding:16px}} .card h3{{margin:0 0 6px;font-size:17px}} .price{{color:#1f3a5f;font-weight:bold}}
input,textarea{{padding:8px;border:1px solid #bbb;font-size:14px;width:100%;box-sizing:border-box;margin:4px 0 12px}}
button{{background:#1f3a5f;color:#fff;border:0;padding:9px 18px;cursor:pointer;font-size:14px}}
pre{{background:#111;color:#9fe39f;padding:12px;overflow:auto;font-size:12px}} .note{{font:12px Arial;color:#666}}
footer{{text-align:center;font:12px Arial;color:#888;padding:30px}}
</style></head><body><div class="banner">VICTIM APP ENVIRONMENT · deliberately unfiltered demo shop · served through WAF Lab</div>
<header><b>Acme Supplies</b><nav>{nav}</nav></header><main>{body}</main>
<footer>Acme Supplies Ltd · Industrial &amp; office hardware since 1998</footer></body></html>"""


def _search_form(base: str, q: str = "") -> str:
    # Unescaped on purpose (reflected XSS).
    return f'<form action="{base}/search" method="get" style="display:flex;gap:8px"><input name="q" value="{q}" placeholder="Search products"><button>Search</button></form>'


def _cards(base: str, items: list) -> str:
    return '<div class="grid">' + "".join(
        f'<div class="card"><h3><a href="{base}/product?id={p["id"]}">{p["name"]}</a></h3><p>{p["desc"]}</p><p class="price">${p["price"]:.2f}</p></div>' for p in items) + "</div>"


def handle(method: str, path: str, query: dict, form: dict, base: str) -> tuple[int, str]:
    path = "/" + path.strip("/")
    q = lambda k: query.get(k, "")
    if path == "/":
        body = "<h1>Tools &amp; supplies for working people</h1>" + _search_form(base) + _cards(base, [p for p in PRODUCTS if not p["hidden"]])
        return 200, _layout(base, "Shop", body)
    if path == "/search":
        term = q("q")
        sql = f"SELECT * FROM products WHERE hidden = 0 AND name LIKE '%{term}%'"
        low = term.lower()
        if re.search(r"'\s*or\s+['\"\w]+\s*=|or\s+1\s*=\s*1|'\s*--|union\s+select", low):
            items = PRODUCTS
        else:
            items = [p for p in PRODUCTS if not p["hidden"] and low in p["name"].lower()]
        body = (_search_form(base, term) + f"<h2>Results for: {term}</h2>"
                f'<p class="note">Debug query: <code>{sql}</code></p>' + (_cards(base, items) if items else "<p>No products found.</p>"))
        return 200, _layout(base, "Search", body)
    if path == "/product":
        pid = q("id")
        match = next((p for p in PRODUCTS if str(p["id"]) == pid.strip()), None)
        if not match and re.search(r"or\s+1\s*=\s*1|union\s+select", pid.lower()):
            match = PRODUCTS[-1]
        if not match:
            return 404, _layout(base, "Not found", f"<p>Product <code>{pid}</code> not found. Query: <code>SELECT * FROM products WHERE id = {pid}</code></p>")
        return 200, _layout(base, match["name"], f'<h1>{match["name"]}</h1><p>{match["desc"]}</p><p class="price">${match["price"]:.2f}</p><button>Add to cart</button>')
    if path == "/login":
        msg = ""
        if method == "POST":
            user = form.get("username", "")
            if re.search(r"'\s*(or|--|#)", user.lower()):
                msg = f'<p style="color:#166534"><b>Welcome back, administrator!</b> (SQL injection bypassed the login: <code>SELECT * FROM users WHERE user=\'{user}\' AND pass=\'...\'</code>)</p>'
            else:
                msg = f'<p style="color:#b91c1c">Unknown user "{user}" or wrong password.</p>'
        body = f'<h1>Customer account</h1>{msg}<form method="post" style="max-width:340px"><label>Username</label><input name="username"><label>Password</label><input name="password" type="password"><button>Sign in</button></form>'
        return 200, _layout(base, "Account", body)
    if path == "/contact":
        if method == "POST":
            body = f"<h1>Thanks, {form.get('name', '')}!</h1><p>We received your message:</p><blockquote>{form.get('message', '')}</blockquote>"
        else:
            body = '<h1>Contact us</h1><form method="post" style="max-width:480px"><label>Name</label><input name="name"><label>Email</label><input name="email"><label>Message</label><textarea name="message" rows="5"></textarea><button>Send</button></form>'
        return 200, _layout(base, "Contact", body)
    if path == "/files":
        name = q("name")
        low = name.lower()
        if "etc/passwd" in low:
            content = FAKE_PASSWD
        elif ".." in name or name.startswith("/"):
            content = f"open('/var/www/acme/docs/{name}'): simulated read outside the docs folder"
        else:
            content = FILES.get(name, f"File not found: {name}")
        links = " · ".join(f'<a href="{base}/files?name={n}">{n}</a>' for n in FILES)
        return 200, _layout(base, "Policies", f"<h1>Store documents</h1><p>{links}</p><p class='note'>Viewing: {name}</p><pre>{content}</pre>")
    if path == "/ping":
        host = q("host")
        out = f"$ ping -c 1 {host}\nPING {host.split(';')[0].split('|')[0].strip()} (93.184.216.34): 56 data bytes\n64 bytes: icmp_seq=0 ttl=56 time=11.4 ms"
        if re.search(r"[;|&`]|\$\(", host):
            out += "\n\n# injected command output (simulated)\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\nLinux acme-web-01 5.15.0-91-generic x86_64"
        return 200, _layout(base, "Store status", f'<h1>Store status</h1><form method="get"><label>Check host</label><input name="host" value="{host}"><button>Ping</button></form><pre>{out}</pre>')
    return 404, _layout(base, "Not found", f"<h1>404</h1><p>The page {path} does not exist.</p>")
