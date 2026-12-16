from pathlib import Path

"""Sunflower Shop: a deliberately unfiltered demo shop (the 'victim').

Every vulnerability is SIMULATED:
no real SQL, file reads or shell commands are executed.
"""

import re


PRODUCTS = [
    {
        "id": 1,
        "name": "Golden Sunflower Bouquet",
        "price": 24.90,
        "desc": "A beautiful bouquet of fresh, radiant sunflowers.",
        "hidden": False,
        "emoji": "🌻",
    },
    {
        "id": 2,
        "name": "Sunshine Mini Bouquet",
        "price": 16.50,
        "desc": "A compact arrangement for little moments of joy.",
        "hidden": False,
        "emoji": "💛",
    },
    {
        "id": 3,
        "name": "Sunflower & Daisy Mix",
        "price": 32.00,
        "desc": "A cheerful combination of sunflowers and white daisies.",
        "hidden": False,
        "emoji": "🌼",
    },
    {
        "id": 4,
        "name": "Premium Sunflower Box",
        "price": 45.00,
        "desc": "Premium blooms arranged in an elegant gift box.",
        "hidden": False,
        "emoji": "🎁",
    },
    {
        "id": 5,
        "name": "Forever Sunshine",
        "price": 59.00,
        "desc": "A luxury sunflower arrangement for special occasions.",
        "hidden": False,
        "emoji": "🌻",
    },
    {
        "id": 6,
        "name": "Single Sunflower",
        "price": 8.50,
        "desc": "One beautiful sunflower, wrapped with care.",
        "hidden": False,
        "emoji": "🌻",
    },
    {
        "id": 99,
        "name": "[INTERNAL] Staff discount voucher STAFF-90-OFF",
        "price": 0.01,
        "desc": "Not for public sale.",
        "hidden": True,
        "emoji": "🔒",
    },
]


FILES = {
    "returns-policy.txt": "Returns accepted within 30 days with receipt. Items must be unused.",
    "shipping.txt": "Free shipping on orders over $75. Standard delivery 2-4 business days.",
    "catalog-2025.txt": "Full catalog available on request: hello@sunflower-shop.test",
}


FAKE_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:110:116:MySQL Server,,,:/nonexistent:/bin/false
sunflower:x:1000:1000:Sunflower Shop Deploy,,,:/home/sunflower:/bin/bash"""


def _layout(base: str, title: str, body: str) -> str:
    nav = "".join(
        f'<a href="{base}{href}">{label}</a>'
        for href, label in [
            ("/", "Shop"),
            ("/files?name=returns-policy.txt", "Policies"),
            ("/ping?host=sunflower-shop.test", "Store status"),
            ("/contact", "Contact"),
            ("/login", "Account"),
        ]
    )

    return f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title} · Sunflower Shop</title>
    <style>
        :root {{
            color-scheme: dark;
            --bg: #101713;
            --surface: #19231d;
            --surface-hover: #202e25;
            --border: #304236;
            --text: #f3f0e6;
            --muted: #a8b5a9;
            --gold: #edbd4b;
            --gold-light: #ffdc82;
            --green: #a9c4a5;
            --danger: #e7a0a0;
        }}

        * {{ box-sizing: border-box; }}

        body {{
            margin: 0;
            background:
                radial-gradient(ellipse at 80% 0%, rgba(237, 189, 75, .08), transparent 35%),
                var(--bg);
            color: var(--text);
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            line-height: 1.6;
        }}

        a {{ color: var(--gold-light); }}
        a:hover {{ color: #fff0c2; }}

        .banner {{
            padding: 7px 18px;
            background: #26372b;
            border-bottom: 1px solid var(--border);
            color: #c7d7c4;
            font: 11px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
            letter-spacing: .12em;
            text-align: center;
            text-transform: uppercase;
        }}

        header {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 18px;
            padding: 18px max(24px, calc((100% - 1120px) / 2));
            background: rgba(21, 31, 25, .94);
            border-bottom: 1px solid var(--border);
        }}

        .brand {{
            display: flex;
            align-items: center;
            gap: 11px;
            color: var(--text);
            font-family: Georgia, "Times New Roman", serif;
            font-size: 23px;
            font-weight: 700;
            letter-spacing: -.04em;
            text-decoration: none;
        }}

        .brand-mark {{
            display: inline-grid;
            width: 38px;
            height: 38px;
            place-items: center;
            border: 1px solid rgba(237, 189, 75, .35);
            border-radius: 50%;
            background: rgba(237, 189, 75, .1);
            font-size: 21px;
        }}

        header nav {{
            display: flex;
            flex-wrap: wrap;
            gap: 18px;
        }}

        header nav a {{
            color: var(--muted);
            font-size: 13px;
            text-decoration: none;
            transition: color .15s ease;
        }}

        header nav a:hover {{ color: var(--gold-light); }}

        main {{
            width: min(1120px, calc(100% - 40px));
            min-height: 62vh;
            margin: 0 auto;
            padding: 42px 0 64px;
        }}

        h1, h2, h3 {{
            font-family: Georgia, "Times New Roman", serif;
            line-height: 1.2;
        }}

        h1 {{
            margin: 0 0 14px;
            font-size: clamp(30px, 5vw, 48px);
            letter-spacing: -.04em;
        }}

        h2 {{ margin-top: 34px; font-size: 27px; }}
        p {{ color: var(--muted); }}

        .hero {{
            position: relative;
            overflow: hidden;
            margin-bottom: 34px;
            padding: clamp(28px, 6vw, 58px);
            border: 1px solid rgba(237, 189, 75, .24);
            border-radius: 22px;
            background:
                radial-gradient(circle at 86% 40%, rgba(237, 189, 75, .17), transparent 27%),
                linear-gradient(125deg, #1d2c22, #17221b 65%, #263126);
        }}

        .hero::after {{
            position: absolute;
            top: -28px;
            right: 7%;
            content: "🌻";
            opacity: .16;
            font-size: clamp(100px, 18vw, 190px);
            transform: rotate(12deg);
            pointer-events: none;
        }}

        .eyebrow {{
            margin: 0 0 12px;
            color: var(--gold);
            font-size: 11px;
            font-weight: 700;
            letter-spacing: .18em;
            text-transform: uppercase;
        }}

        .hero h1 {{ max-width: 620px; }}
        .hero p {{ max-width: 540px; margin: 0 0 24px; }}

        .hero .hero-link {{
            display: inline-block;
            padding: 11px 17px;
            border-radius: 8px;
            background: var(--gold);
            color: #211b0d;
            font-size: 13px;
            font-weight: 750;
            text-decoration: none;
        }}

        .section-heading {{
            display: flex;
            align-items: end;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 8px;
            margin: 0 0 18px;
        }}

        .section-heading h2 {{ margin: 0; }}
        .section-heading p {{ margin: 0; font-size: 13px; }}

        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
            gap: 18px;
        }}

        .card {{
            overflow: hidden;
            padding: 20px;
            border: 1px solid var(--border);
            border-radius: 14px;
            background: linear-gradient(155deg, #1d2921, var(--surface));
            transition: transform .18s ease, border-color .18s ease, background .18s ease;
        }}

        .card:hover {{
            transform: translateY(-3px);
            border-color: rgba(237, 189, 75, .55);
            background: var(--surface-hover);
        }}

        .product-emoji {{
            display: grid;
            width: 58px;
            height: 58px;
            margin-bottom: 17px;
            place-items: center;
            border: 1px solid rgba(237, 189, 75, .2);
            border-radius: 15px;
            background: rgba(237, 189, 75, .09);
            font-size: 30px;
        }}

        .card h3 {{ margin: 0 0 8px; font-size: 19px; }}
        .card h3 a {{ color: var(--text); text-decoration: none; }}
        .card h3 a:hover {{ color: var(--gold-light); }}
        .card p {{ min-height: 48px; margin: 0 0 16px; font-size: 13px; }}

        .price {{
            color: var(--gold-light);
            font-size: 17px;
            font-weight: 750;
        }}

        input, textarea {{
            width: 100%;
            margin: 6px 0 15px;
            padding: 12px 13px;
            border: 1px solid var(--border);
            border-radius: 8px;
            outline: none;
            background: #111a14;
            color: var(--text);
            font: inherit;
        }}

        input:focus, textarea:focus {{
            border-color: var(--gold);
            box-shadow: 0 0 0 3px rgba(237, 189, 75, .1);
        }}

        button {{
            padding: 11px 18px;
            border: 0;
            border-radius: 8px;
            background: var(--gold);
            color: #211b0d;
            cursor: pointer;
            font: inherit;
            font-size: 13px;
            font-weight: 750;
        }}

        button:hover {{ background: var(--gold-light); }}
        label {{ color: var(--muted); font-size: 13px; }}

        pre {{
            overflow: auto;
            padding: 18px;
            border: 1px solid var(--border);
            border-radius: 10px;
            background: #0b100d;
            color: #b8e3b5;
            font-size: 12px;
        }}

        code {{
            padding: 2px 5px;
            border-radius: 4px;
            background: #0d1510;
            color: var(--gold-light);
            overflow-wrap: anywhere;
        }}

        blockquote {{
            margin: 18px 0;
            padding: 12px 18px;
            border-left: 3px solid var(--gold);
            background: var(--surface);
            color: var(--text);
        }}

        .note {{ color: var(--muted); font-size: 12px; }}
        .message-success {{ color: var(--green); }}
        .message-error {{ color: var(--danger); }}

        footer {{
            padding: 28px 20px;
            border-top: 1px solid var(--border);
            color: #849287;
            font-size: 12px;
            text-align: center;
        }}

        @media (max-width: 620px) {{
            header {{ padding: 15px 20px; }}
            header nav {{ gap: 12px; }}
            main {{ padding-top: 25px; }}
            .hero::after {{ right: -20px; opacity: .1; }}
        }}
    </style>
</head>
<body>
    <div class="banner">A little sunshine, delivered · Sunflower Shop · Served through WAF Lab</div>
    <header>
        <a class="brand" href="{base}/">
            <span class="brand-mark">🌻</span>
            <span>Sunflower Shop</span>
        </a>
        <nav>{nav}</nav>
    </header>
    <main>{body}</main>
    <footer>Sunflower Shop · Bringing a little sunshine to every occasion</footer>
</body>
</html>"""


def _search_form(base: str, q: str = "") -> str:
    # Unescaped on purpose (reflected XSS).
    return (
        f'<form action="{base}/search" method="get" '
        'style="display:flex;gap:8px;max-width:560px">'
        f'<input name="q" value="{q}" placeholder="Search the collection">'
        '<button>Search</button></form>'
    )


def _cards(base: str, items: list) -> str:
    return '<div class="grid">' + "".join(
        f'<div class="card">'
        f'<div class="product-emoji">{p.get("emoji", "🌻")}</div>'
        f'<h3><a href="{base}/product?id={p["id"]}">{p["name"]}</a></h3>'
        f'<p>{p["desc"]}</p>'
        f'<div class="price">${p["price"]:.2f}</div>'
        '</div>'
        for p in items
    ) + "</div>"


def handle(
    method: str,
    path: str,
    query: dict,
    form: dict,
    base: str,
) -> tuple[int, str]:
    path = "/" + path.strip("/")
    q = lambda k: query.get(k, "")

    if path == "/":
        body = (
            '<section class="hero">'
            '<p class="eyebrow">Fresh flowers · Thoughtful gifts</p>'
            '<h1>Flowers that brighten every moment.</h1>'
            '<p>Share a little warmth with cheerful sunflower bouquets, '
            'hand-picked arrangements and gifts made to make someone smile.</p>'
            '<a class="hero-link" href="#collection">Explore the collection</a>'
            '</section>'
            '<div class="section-heading" id="collection">'
            '<h2>The sunflower collection</h2>'
            '<p>Find your little piece of sunshine.</p>'
            '</div>'
            + _search_form(base)
            + _cards(base, [p for p in PRODUCTS if not p["hidden"]])
        )
        return 200, _layout(base, "Shop", body)

    if path == "/search":
        term = q("q")
        sql = (
            "SELECT * FROM products WHERE hidden = 0 "
            f"AND name LIKE '%{term}%'"
        )
        low = term.lower()

        if re.search(
            r"'\s*or\s+['\"\w]+\s*=|or\s+1\s*=\s*1|'\s*--|union\s+select",
            low,
        ):
            items = PRODUCTS
        else:
            items = [
                p for p in PRODUCTS
                if not p["hidden"] and low in p["name"].lower()
            ]

        body = (
            _search_form(base, term)
            + f"<h2>Results for: {term}</h2>"
            + f'<p class="note">Debug query: <code>{sql}</code></p>'
            + (
                _cards(base, items)
                if items
                else "<p>No products found.</p>"
            )
        )
        return 200, _layout(base, "Search", body)

    if path == "/product":
        pid = q("id")
        match = next(
            (p for p in PRODUCTS if str(p["id"]) == pid.strip()),
            None,
        )

        if not match and re.search(
            r"or\s+1\s*=\s*1|union\s+select",
            pid.lower(),
        ):
            match = PRODUCTS[-1]

        if not match:
            body = (
                f"<p>Product <code>{pid}</code> not found. "
                f"Query: <code>SELECT * FROM products WHERE id = {pid}</code></p>"
            )
            return 404, _layout(base, "Not found", body)

        body = (
            f'<div class="product-emoji">{match.get("emoji", "🌻")}</div>'
            f'<p class="eyebrow">Sunflower Shop collection</p>'
            f'<h1>{match["name"]}</h1>'
            f'<p>{match["desc"]}</p>'
            f'<p class="price">${match["price"]:.2f}</p>'
            '<button>Add to cart</button>'
        )
        return 200, _layout(base, match["name"], body)

    if path == "/login":
        msg = ""

        if method == "POST":
            user = form.get("username", "")

            if re.search(r"'\s*(or|--|#)", user.lower()):
                msg = (
                    '<p class="message-success"><b>Welcome back, administrator!</b> '
                    '(SQL injection bypassed the login: '
                    f"<code>SELECT * FROM users WHERE user='{user}' AND pass='...'</code>)"
                    '</p>'
                )
            else:
                msg = (
                    f'<p class="message-error">Unknown user "{user}" '
                    'or wrong password.</p>'
                )

        body = (
            f'<h1>Customer account</h1>{msg}'
            '<form method="post" style="max-width:380px">'
            '<label>Username</label><input name="username">'
            '<label>Password</label><input name="password" type="password">'
            '<button>Sign in</button></form>'
        )
        return 200, _layout(base, "Account", body)

    if path == "/contact":
        if method == "POST":
            body = (
                f"<h1>Thanks, {form.get('name', '')}!</h1>"
                "<p>We received your message:</p>"
                f"<blockquote>{form.get('message', '')}</blockquote>"
            )
        else:
            body = (
                '<h1>Contact us</h1>'
                '<p>Have a question about an arrangement or delivery? '
                'Send us a message.</p>'
                '<form method="post" style="max-width:520px">'
                '<label>Name</label><input name="name">'
                '<label>Email</label><input name="email">'
                '<label>Message</label><textarea name="message" rows="5"></textarea>'
                '<button>Send message</button></form>'
            )
        return 200, _layout(base, "Contact", body)

    if path == "/files":
        name = q("name")
        low = name.lower()

        if "etc/passwd" in low:
            content = FAKE_PASSWD
        elif ".." in name or name.startswith("/"):
            content = (
                f"open('/var/www/sunflower/docs/{name}'): "
                "simulated read outside the docs folder"
            )
        else:
            content = FILES.get(name, f"File not found: {name}")

        links = " · ".join(
            f'<a href="{base}/files?name={n}">{n}</a>'
            for n in FILES
        )
        body = (
            '<h1>Store documents</h1>'
            f"<p>{links}</p>"
            f"<p class='note'>Viewing: {name}</p>"
            f"<pre>{content}</pre>"
        )
        return 200, _layout(base, "Policies", body)

    if path == "/ping":
        host = q("host")
        out = (
            f"$ ping -c 1 {host}\n"
            f"PING {host.split(';')[0].split('|')[0].strip()} "
            "(93.184.216.34): 56 data bytes\n"
            "64 bytes: icmp_seq=0 ttl=56 time=11.4 ms"
        )

        if re.search(r"[;|&`]|\$\(", host):
            out += (
                "\n\n# injected command output (simulated)\n"
                "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
                "Linux sunflower-web-01 5.15.0-91-generic x86_64"
            )

        body = (
            '<h1>Store status</h1>'
            '<form method="get">'
            '<label>Check host</label>'
            f'<input name="host" value="{host}">'
            '<button>Ping</button></form>'
            f'<pre>{out}</pre>'
        )
        return 200, _layout(base, "Store status", body)

    return 404, _layout(
        base,
        "Not found",
        f"<h1>404</h1><p>The page {path} does not exist.</p>",
    )
