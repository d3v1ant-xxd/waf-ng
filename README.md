## Architecture & Dashboard Showcase

### 1. WAF Architecture

![WAF Architecture](docs/images/Architecture.png)

**Architecture Overview**

An overview of the Web Application Firewall (WAF), illustrating its core components, request-processing workflow, detection pipeline, enforcement mechanisms, and integration with supporting services. The brochure provides a high-level understanding of how the system operates, from incoming HTTP requests to threat detection and response.

---

### 2. Live Traffic Feed

![Live Traffic Feed](docs/images/D1_LIVE_FEED.png)

**Live Traffic Monitoring**

Provides visibility into incoming web traffic and request activity. The dashboard offers a centralized view of requests passing through the WAF, helping administrators monitor application traffic and identify potentially suspicious activity.

### 3. Attackers

![Attackers Dashboard](docs/images/D2_ATTACKERS.png)

**Attacker Intelligence**

Displays information about identified and blocked attackers, including their IP addresses. This view helps administrators identify recurring sources of malicious traffic and monitor hostile activity targeting the protected application.

### 4. Threat Statistics

![Threat Statistics Dashboard](docs/images/D3_THREAT_STATS.png)

**Security Analytics & Threat Statistics**

Presents summarized security metrics and threat statistics, providing an overview of detected malicious activity. It helps administrators understand attack patterns and assess the security posture of the protected application.

### 5. Attack Playground

![Attack Playground](docs/images/D4_ATTACK_PLAYGROUND.png)

**Attack Simulation Environment**

Provides an environment for generating test traffic and simulating attack scenarios against the protected application. It can be used to evaluate detection behavior, validate security controls, and observe how the WAF responds to different inputs.

### 6. Detection Modules

![Detection Modules Dashboard](docs/images/D5_DETECTION_MODULES.png)

**Detection Engine Visibility**

Provides visibility into the WAF's detection capabilities and security modules. This section helps administrators understand the different detection mechanisms contributing to request inspection and threat identification.

### 7. Enforcement Policy

![Enforcement Policy Dashboard](docs/images/D6_ENFORCEMENT_POLICY.png)

**Security Enforcement & Access Control**

Provides visibility into the policies governing how the WAF handles detected threats. These controls define the enforcement behavior applied to suspicious or malicious requests.

### 8. Honeypots

![Honeypots Dashboard](docs/images/D7_HONEYPOTS.png)

**Honeypot Monitoring**

Provides visibility into honeypot activity, helping administrators observe interactions with decoy resources and identify potentially malicious reconnaissance or probing behavior.

### 9. SIEM Integration

![SIEM Integration Dashboard](docs/images/D8_SIEM_INTEGRATION.png)

**Security Information & Event Management**

Showcases the WAF's SIEM integration capabilities, providing visibility into security event handling and centralized security monitoring workflows. This supports broader security analysis and incident investigation.



# WAF Lab: User Manual

Version 2 (detect + enforce, Docker, built-in login) · Updated December 2026

This manual covers everything from first sign-in to having WAF Lab in front of a website, tuned, and feeding your SIEM. Read sections 1–3 once. After that, use the rest as reference.

---

## Contents

1. [What WAF Lab is (and isn't)](#1-what-waf-lab-is-and-isnt)
2. [How the pieces fit together](#2-how-the-pieces-fit-together)
3. [First sign-in and owner account](#3-first-sign-in-and-owner-account)
4. [Dashboard tour](#4-dashboard-tour)
5. [Sites: attaching and detaching websites](#5-sites-attaching-and-detaching-websites)
6. [Locking your origin server (critical)](#6-locking-your-origin-server-critical)
7. [Detection modules and anomaly scoring](#7-detection-modules-and-anomaly-scoring)
8. [Profiles: default vs per-site settings](#8-profiles-default-vs-per-site-settings)
9. [Web honeypots](#9-web-honeypots)
10. [Tuning workflow: from noisy to trustworthy](#10-tuning-workflow-from-noisy-to-trustworthy)
11. [Attacking it: playground and real tools](#11-attacking-it-playground-and-real-tools)
12. [Reading an event](#12-reading-an-event)
13. [Attackers and stats](#13-attackers-and-stats)
14. [SIEM integration: Wazuh, Splunk, Elastic, webhooks](#14-siem-integration-wazuh-splunk-elastic-webhooks)
15. [Go-live checklist: pointing it at your site](#15-go-live-checklist-pointing-it-at-your-site)
16. [Running it yourself from GitHub](#16-running-it-yourself-from-github)
17. [Known limitations and roadmap](#17-known-limitations-and-roadmap)
18. [Troubleshooting](#18-troubleshooting)
19. [Reference: rule IDs, verdicts, API](#19-reference-rule-ids-verdicts-api)
20. [Glossary](#20-glossary)

---

## 1. What WAF Lab is (and isn't)

WAF Lab is a **web application firewall (WAF)** built as a **reverse proxy**. Visitors talk to the WAF, the WAF inspects every request, and then it forwards the request to your real website (the **origin**). It is:

- **Detachable.** It only knows each site's upstream address. You can attach, detach or swap sites without touching their code.
- **Modular.** Seven independent detection modules each add points to an **anomaly score**. This follows the OWASP Core Rule Set (CRS) model used by ModSecurity, Coraza and most commercial WAFs.
- **Detect first, then enforce.** In **Detect** mode it records what it *would* do. In **Enforce** mode it blocks (403), jails IPs, tarpits them and withholds leaking responses. Real rollouts always start in Detect to remove false positives.
- **Built for learning.** It includes a deliberately vulnerable demo shop, honeypot decoys, an attack playground and SIEM-ready events.

What it does **not** do (and no WAF does on its own):

| Threat | Why a WAF doesn't cover it | What does |
|---|---|---|
| Network/volumetric DDoS (SYN floods, UDP floods) | Happens below HTTP, before the WAF ever sees a request | CDN/scrubbing service, cloud provider DDoS protection |
| Vulnerable application code | The WAF is a "virtual patch". Clever payloads can still get past it | Fix the code: parameterised queries, output encoding |
| Unpatched software | The WAF can't patch your CMS or libraries | Patch management |
| Weak authentication / broken access control | These are business-logic flaws | Proper auth, MFA, authorisation checks |
| Non-web ports (SSH, RDP, DB) | The WAF only sees HTTP(S) | Network firewall, VPN, port honeypots on a separate machine |

> **Detect vs Enforce.** In Detect mode verdicts read "would block" and attacks still reach the site so you can see their effect. Switch to Enforce on the **Enforcement** page once legitimate traffic is clean (§7a).

---

## 2. How the pieces fit together

### Industry architecture (what you're learning to build)

```
                   DNS: xyz.com ──▶ WAF public IP
   ┌──────────┐      ┌───────────────────────────────┐      ┌──────────────────┐
   │ visitors │ ───▶ │   WAF  (reverse proxy, public)│ ───▶ │ ORIGIN (hidden)  │
   │ attackers│ HTTPS│  normalize → modules → score  │ token│ no public DNS    │
   └──────────┘      │  log → block / jail / tarpit  │ /mTLS│ firewall: WAF IPs│
                     └──────┬───────────────┬────────┘      └──────────────────┘
                            │               │
                    decoy paths        JSON events
                  (web honeypots)   ──▶ Wazuh / SIEM
```

Correction to the original plan: the WAF is **not** on a hidden subdomain. It sits at the **public** address. The **origin** is what you hide.

### How WAF Lab maps to this

| Industry piece | WAF Lab |
|---|---|
| `xyz.com` points at the WAF | Each site gets a WAF address: `https://<your-waf-host>/api/s/<slug>/` |
| Origin server | The site's **upstream URL** (any public `http(s)://` address) |
| Origin locked to WAF only | WAF sends an **origin token** header `X-WAF-Origin-Token` that your server checks (§6) |
| WAF logs → SIEM | JSON-lines export, Wazuh rule pack, outgoing webhook (§14) |

### Request pipeline (what happens to every request)

1. **Receive** at `/api/s/<slug>/<path>`. Unknown slug → 404. Detached site → 503.
2. **Identify the source:** client IP (from `X-Forwarded-For`), then country (approximate lookup through ip-api.com).
3. **Normalise inputs** so encoded tricks can't hide: up to 3 rounds of URL decoding, HTML entity decoding, null-byte removal, SQL comment `/**/` removal, lower-casing and whitespace collapsing.
4. **Inspect** the path, every query parameter (names and values), the form or raw body, and these headers: `User-Agent`, `Referer`, `Cookie`, `X-Forwarded-Host`.
5. **Score:** every matching rule adds `severity points × module weight`.
6. **Honeypot check:** if the path is a decoy, add +5 and answer with fake content. The request is **not** forwarded.
7. **Verdict:** `score ≥ threshold` → WOULD BLOCK. `0 < score < threshold` → SUSPICIOUS. `0` → CLEAN.
8. **Forward** to the upstream (log-only), with `X-Forwarded-For`, `X-Forwarded-By: waf-lab` and `X-WAF-Origin-Token` added.
9. **Log** the event (kept 30 days), tag the IP if needed, and send to the webhook if one is configured.

Every response carries an `x-request-id` header that matches the event ID in the dashboard.

---

## 3. First sign-in and owner account

WAF Lab has a **single owner** account (username + password). There's no sign-up page.

- **Docker:** the owner is created on first start from `ADMIN_USERNAME` / `ADMIN_PASSWORD` in `.env`. `scripts/init-env.sh` generates a random password and prints it. See `docs/LOCAL_SETUP.md`.
- **Sign in** at `/sign-in`. Then change the password with the **key icon** at the top right (10+ characters). Changing it signs out every other session.
- **Forgot it?** `docker compose exec backend python reset_admin.py admin 'new-long-password'`

How the login is protected:
- passwords hashed with bcrypt (cost 12)
- the session is a signed token in an **httpOnly, SameSite=Strict** cookie, scoped to `/api` and valid for 12 hours
- 5 wrong passwords from one IP lock that username for 15 minutes
- every state-changing request needs a CSRF header the browser app adds automatically

The WAF addresses (`/api/s/...`) are public on purpose, because that's what visitors and attackers use. The dashboard and its APIs need the owner session.

---

## 4. Dashboard tour

| Page | What it's for |
|---|---|
| **Live Feed** | Requests streaming in every 2.5 s, colour-coded by verdict. Filter by verdict, honeypot hits or a search term. Click a row to open the **request inspector**. Pause or clear the feed with the buttons at the top right. |
| **Attackers** | Source IPs ranked by total anomaly score, with country, would-block/suspicious/honeypot counts, tools detected and tags. Click a card for the IP's timeline. |
| **Threat Stats** | Traffic over time, attacks by module, top payload fragments, top targeted paths, attacks by site, attacker countries. Ranges: 1 h, 24 h, 7 d, 30 d. |
| **Attack Playground** | Fire sample or custom payloads through the WAF at any attached site, from a simulated source IP. |
| **Detection Modules** | Turn each module on or off, set paranoia and weight, and edit the threshold, rate limits and IP/country lists, per profile. |
| **Web Honeypots** | Arm or disarm decoys, add or remove decoy paths, see recent honeypot hits. |
| **Sites** | Attach, detach, add or delete sites. Copy WAF addresses and origin tokens. |
| **SIEM & Wazuh** | Event format, JSONL export, Wazuh pack, webhook. |
| **Setup Guide** | Architecture notes and copy-paste commands for real attack tools. |

The **site selector** in the top bar ("All sites" / a specific site) filters the Feed, Attackers, Stats, Honeypot hits and exports.

Colours: green = clean, amber = suspicious, red = would block, pink = honeypot.

---

## 5. Sites: attaching and detaching websites

### The built-in demo shop

**Acme Supplies** (slug `acme`) is attached by default. It's a believable small shop with deliberately unfiltered pages, so you always have a safe target:

| Page | Simulated weakness | Try |
|---|---|---|
| `/search?q=` | Reflected XSS and SQL injection (shows the "debug query"; `' OR 1=1 --` reveals a hidden internal product) | `q=<script>alert(1)</script>` |
| `/product?id=` | SQL injection | `id=1 UNION SELECT ...` |
| `/login` (POST) | SQL login bypass | username `admin'--` |
| `/contact` (POST) | Stored-style XSS reflection | message with `<img onerror>` |
| `/files?name=` | Path traversal (fake `/etc/passwd`) | `name=../../../../etc/passwd` |
| `/ping?host=` | Command injection (fake output) | `host=1.1.1.1; id` |

All of these are **simulated**: no real SQL, file read or shell command ever runs. The shop can be detached but not deleted.

Its origin is reachable at `/api/_origin/acme/`, and that address refuses anything without the WAF's secret token. Use **Sites → "try bypassing the WAF"** to see the 403. That's what a properly locked origin looks like.

### Attaching your own site

1. **Sites → Attach a site.**
2. **Name:** anything, for example "My blog".
3. **Slug:** 2–32 lowercase letters, digits or dashes. This becomes `/api/s/<slug>/`, and it's filled in automatically from the name.
4. **Upstream URL:** the full public address of the real server, e.g. `https://blog-origin.example.com` or `https://203.0.113.10`.
5. Click **Attach site**. The site is attached right away.

Rules for the upstream:
- It must be a public `http://` or `https://` URL. `localhost`, `127.x`, `10.x`, `172.16–31.x`, `192.168.x`, link-local and other private ranges are **refused**. This stops the WAF from being used to probe internal networks (SSRF).
- Only attach sites **you own or are authorised to test**.

### What gets forwarded

- Method, path, query string and body go to `upstream + path`.
- Headers are passed through, except hop-by-hop ones: `Host` (rewritten to the upstream), `Connection`, `Content-Length`, `Transfer-Encoding`, `Accept-Encoding` and the client's own `X-Forwarded-*` / `X-Real-IP`.
- Added: `X-Forwarded-For: <client ip>`, `X-Forwarded-By: waf-lab`, `X-WAF-Origin-Token: <site token>`.
- Response: redirects (`Location`) that point at the upstream are rewritten back to the WAF address. `Strict-Transport-Security` and the upstream's `Content-Security-Policy` are dropped. The WAF adds its own sandbox CSP so proxied pages can't reach your dashboard session. Timeout is 15 s, and an unreachable upstream gives a WAF 502 page.

### Attach / detach

- **Attached** (green): traffic to the WAF address is inspected and forwarded.
- **Detached** (grey): the WAF returns `503 Site detached` and forwards nothing. The site behind it is untouched, and so is its configuration.
- Settings stay with their profile, so detaching and re-attaching (or moving to a new site that uses the default profile) keeps all your tuning.

### Deleting

**Delete** removes the site and its custom profile. Logged events stay until they expire.

> **Path-based addressing caveat:** because each site lives under `/api/s/<slug>/`, sites that use **absolute links** (`href="/about"`, or `https://origin/...`) or cookies tied to a specific domain/path may partly break when browsed through the WAF. API-style targets and simple sites work best. Host-based routing (a possible next step) would remove this limitation.

---

## 6. Locking your origin server (critical)

A WAF you can walk around is useless. Attackers find origin IPs through **old DNS records** (SecurityTrails, ViewDNS), **certificate transparency logs** (crt.sh), **email headers**, **error pages**, and **Shodan/Censys** scans of the IP space. Lock the origin in layers.

### Layer 1: require the origin token (works today)

Each external site has an **origin lock token**. Copy it from its card on the Sites page. The WAF sends it on every forwarded request as `X-WAF-Origin-Token`. Make your server reject anything without it.

**Nginx**
```nginx
server {
    listen 443 ssl;
    server_name blog-origin.example.com;

    if ($http_x_waf_origin_token != "PASTE_TOKEN_HERE") {
        return 403;
    }
    # ... your normal config
}
```

**Apache (2.4)**
```apache
<If "%{HTTP:X-WAF-Origin-Token} != 'PASTE_TOKEN_HERE'">
    Require all denied
</If>
```

**Caddy**
```caddy
blog-origin.example.com {
    @nowaf not header X-WAF-Origin-Token PASTE_TOKEN_HERE
    respond @nowaf 403
    reverse_proxy localhost:8080
}
```

**Express (Node)**
```js
app.use((req, res, next) =>
  req.get("x-waf-origin-token") === process.env.WAF_TOKEN ? next() : res.sendStatus(403));
```

**Flask / FastAPI**
```python
@app.middleware("http")
async def waf_only(request, call_next):
    if request.headers.get("x-waf-origin-token") != os.environ["WAF_TOKEN"]:
        return Response(status_code=403)
    return await call_next(request)
```

Check it: open the upstream URL directly in a browser and you should get **403**. Then open the WAF address and the page should load.

Treat the token as a password. Never put it in client-side code. To rotate it, delete and re-add the site; a "rotate token" button can be added on request.

### Layer 2: firewall to the WAF's IPs (when self-hosted)

In production you also restrict ports 80/443 on the origin so only the WAF's egress IPs can connect:

```bash
# ufw example: allow only the WAF, deny the rest
ufw allow from <WAF_IP> to any port 443 proto tcp
ufw deny 443/tcp
```

> At home your WAF's outgoing IP is your ISP address, which may change. **Rely on the token** (Layer 1) unless you have a fixed IP.

### Layer 3: hide the origin

- Give the origin **no public DNS name**, or a random unrelated one. Never `origin.xyz.com`.
- After moving `xyz.com` behind a WAF, **change the origin IP**. The old one is in DNS history forever.
- Don't send email directly from the origin server, because headers leak its IP. Use a mail provider.
- Don't use a certificate for the origin hostname that ties it to `xyz.com` in CT logs. Use the WAF/CDN's origin certificates or an internal CA.
- Disable or close every port except the one the WAF uses.

### Layer 4: mutual TLS (gold standard, not built yet)

The origin accepts only TLS connections presenting the WAF's client certificate (Cloudflare "Authenticated Origin Pulls" works this way).

---

## 7. Detection modules and anomaly scoring

### Scoring model

| Severity | Points |
|---|---|
| critical | 5 |
| error | 4 |
| warning | 3 |
| notice | 2 |

`rule score = severity points × module weight`. The request score is the **sum** of all matched rules, with each rule counted once per request. Default **threshold = 5**, so one critical hit means WOULD BLOCK.

### Module controls

| Control | Range | Effect |
|---|---|---|
| On/off | — | Disabled modules add nothing |
| Paranoia level (PL) | 1–4 | Higher PLs switch on extra, stricter rules, which catch more and also produce more false positives |
| Weight | 0–5 (step 0.5) | Multiplies that module's points. 0 = observe nothing from it, 2 = double importance |

**Paranoia levels explained** (same idea as OWASP CRS):
- **PL1:** clear attack signatures only. Safe for almost any site. Start here.
- **PL2:** adds broader heuristics, such as lots of SQL special characters, risky HTML tags, scripting clients like `curl/` or `python-requests`, and a missing `Accept` header.
- **PL3:** very strict, e.g. any HTML tag or any `select … from` phrase, any bare `; | & \``. Expect false positives on forms with free text.
- **PL4:** reserved for maximum strictness. In v1 it enables the same rules as PL3.

### The seven modules

**1. SQL injection (942xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 942100 | Quote + OR/AND comparison (`' OR 'a'='a`) | critical | 1 |
| 942110 | Numeric tautology (`OR 1=1`) | critical | 1 |
| 942190 | `UNION [ALL] SELECT` | critical | 1 |
| 942160 | Time-based blind (`SLEEP(`, `BENCHMARK(`, `pg_sleep(`, `WAITFOR DELAY`) | critical | 1 |
| 942200 | Stacked query (`; DROP/INSERT/…`) | critical | 1 |
| 942440 | Comment after quote (`'--`, `'#`, `'/*`) | critical | 1 |
| 942140 | Schema probing (`information_schema`, `sqlite_master`…) | error | 1 |
| 942430 | 6+ SQL special characters | warning | 2 |
| 942330 | `select … from` keyword pair | notice | 3 |

**2. XSS (941xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 941110 | `<script` tag | critical | 1 |
| 941160 | Event handler (`onerror=`, `onload=`…) | critical | 1 |
| 941170 | `javascript:` / `vbscript:` URI | critical | 1 |
| 941200 | JS sinks (`document.cookie`, `alert(`, `eval(`, `fromCharCode`) | error | 1 |
| 941180 | Risky tags (`<iframe`, `<svg`, `<img`, `<object`…) | warning | 2 |
| 941320 | Any HTML tag | notice | 3 |

**3. Path traversal / file inclusion (930xxx, 931xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 930100 | `../` or `..\` (after decoding, so `%2e%2e%2f` is caught too) | critical | 1 |
| 930120 | OS files (`etc/passwd`, `win.ini`, `.ssh/id_rsa`, `web.config`…) | critical | 1 |
| 931100 | Stream wrappers (`php://`, `file://`, `phar://`, `data://`…) | critical | 1 |
| 931110 | Absolute URL as a parameter value (possible RFI) | notice | 2 |

**4. Command injection (932xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 932100 | Shell operator + command (`; cat`, `| nc`, `&& wget`, `` `id` ``) | critical | 1 |
| 932130 | Shell expansion (`$(…)`, backticks, `${IFS}`) | error | 1 |
| 932160 | Shell binary paths (`/bin/sh`, `cmd.exe`, `powershell.exe`) | critical | 1 |
| 932150 | Any bare `; | & \`` | notice | 3 |

**5. Rate limiting (912100)**
- Counts requests per **IP per site** in a sliding window. Default is **60 requests / 60 s**.
- Over the limit → critical hit "Request rate exceeded (would ban)".
- Counters live in memory and reset when the server restarts.

**6. Bad bot / scanner detection (913xxx, 920xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 913100 | Scanner user-agent: sqlmap, nikto, nmap, gobuster, dirb(uster), wpscan, burp, masscan, zgrab, nuclei, ffuf, acunetix, nessus, openvas, hydra, wfuzz, feroxbuster, zap, arachni, commix, whatweb | critical | 1 |
| 913110 | Out-of-band callback domains (Burp Collaborator, oastify, interact.sh…) anywhere in the request | critical | 1 |
| 920320 | Missing `User-Agent` | notice | 1 |
| 913101 | Scripting client UA (`curl/`, `python-requests`, `Go-http-client`…) | notice | 2 |
| 920300 | Missing `Accept` header | notice | 2 |

Detected tools are listed on the event and the attacker card, and the IP gets the `scanner` tag.

**7. IP and country lists (910xxx)**
- **Allow list** (IPs or CIDRs): requests from these IPs **skip inspection entirely** and are always clean. Rate limiting is skipped too. Use it for your own office or monitoring IPs, and use it sparingly.
- **Block list** (IPs or CIDRs) → 910100 critical.
- **Blocked countries** (ISO 3166 two-letter codes, e.g. `RU, CN, KP`) → 910110 critical. The country lookup is approximate.

**8. HTTP protocol enforcement (920xxx / 921xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 920100 | Method not in the allowed list (TRACE, PROPFIND, DEBUG…) | critical | 1 |
| 920400 | Body larger than max body KB (default 1024) | critical | 1 |
| 920380 | More than max arguments (default 255) | error | 1 |
| 920230 | Header bytes over the limit (default 8192) or more than 100 headers | error | 1 |
| 921110 | Request smuggling: Content-Length together with Transfer-Encoding, or non-chunked TE | critical | 1 |
| 921130 | CRLF / response splitting (`%0d%0aSet-Cookie:`) | critical | 1 |
| 920270 | Null byte / control characters | critical | 1 |
| 920440 | Restricted extension (.bak .old .sql .ini .log .swp .conf .db .pem .key…) | error | 1 |
| 920450 | httpoxy `Proxy:` / `X-Original-URL` / `X-Rewrite-URL` headers | error | 1 |
| 920420 | Body Content-Type not allowed | warning | 2 |

Limits and lists are edited on the **Enforcement** page.

**9. Code / template / Log4Shell / XXE / NoSQL injection (93x / 944xxx)**
| ID | Rule | Sev | PL |
|---|---|---|---|
| 944150 | Log4Shell `${jndi:…}` (including obfuscated `${${lower:j}ndi:`) | critical | 1 |
| 933100 | PHP code (`<?php`, `system(`, `shell_exec(`, `base64_decode(`) | critical | 1 |
| 944100 | XML external entity (`<!ENTITY … SYSTEM`) | critical | 1 |
| 934100 | Server-side template injection (`{{7*7}}`, `${7*7}`, `<%= %>`) | error | 1 |
| 942290 | MongoDB operators (`user[$ne]=`, `{"$where":…}`) in query, form or JSON | error | 1 |
| 944210 | Java serialized object (`rO0AB`, `aced0005`) | error | 2 |
| 944130 | Expression language / OGNL | warning | 2 |

**Custom rules (990000–999999):** your own regex "virtual patches" (§7b).

**Response inspection / data leakage (95x):** after the upstream answers, its body is scanned for SQL errors (951100), disclosed SQL queries (951110), `/etc/passwd` contents (950130), command output `uid=… gid=…` (954100), PHP errors (953100), stack traces (952100), directory listings (950140), private keys (950150), and 5xx status codes (950100). These add to a separate **outbound score** (default threshold 4). A leak is strong evidence that an attack **worked**. Try the demo shop's `/files` traversal: inbound rules fire and outbound 950130 fires too.

JSON bodies are flattened and every value is inspected as `ARGS_JSON:<path>`. Executable MySQL comments (`/*!50000UNION*/`) are unwrapped before matching.

### Changing the threshold

- Lower (e.g. 3): even single warnings become WOULD BLOCK. Stricter and noisier.
- Higher (e.g. 10): needs two critical hits. Fewer false positives, but you'll miss single-vector attacks.
- CRS's production default is 5 at PL1. Keep that unless you have data that says otherwise.

Click **Save profile** after changes. They apply to the very next request.

---

## 7a. Enforcement: block, jail, tarpit

Set on the **Enforcement** page, per profile.

| Setting | Default | Effect |
|---|---|---|
| Mode | Detect | **Enforce** makes the actions below real |
| Per-module **enforce** switch (Detection Modules) | on | Off = the module still scores and logs but never causes a block. Use it to keep a noisy module observe-only |
| Jail | on, 15 min | Honeypot visitors and rate-limit offenders are jailed automatically. Jail is per IP, across all sites |
| Tarpit | 2 s | Jailed IPs wait this long before their 403 (max 10 s), which wastes scanner time |
| Response inspection | on, threshold 4 | In Enforce mode, a leaking response is replaced by a 403 (`blocked_response`) |
| Security headers | on | Adds nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy and COOP to proxied responses. Strips Server / X-Powered-By |

What happens to a request in **Enforce** mode:
1. IP jailed → tarpit, then **403**. Action `jailed`. Nothing is forwarded.
2. Honeypot path → fake content (always), then the IP is jailed. Action `honeypot`.
3. Score from *enforcing* modules ≥ threshold → **403** with a request ID. Action `blocked`. Nothing is forwarded.
4. Otherwise it's forwarded. If the response leaks and the outbound score ≥ its threshold → **403**. Action `blocked_response`.

In **Detect** mode the same decisions are only logged (e.g. `would jail: honeypot /.env`). No jail entries are created, so switching to Enforce never suddenly locks out visitors from earlier testing.

Visitors' passwords, tokens and auth headers are redacted before events are stored or written to the Wazuh log (honeypot request bodies are kept as attacker intel). Signing out revokes every issued session.

Manage jail on **Attackers**: the jail panel lists active entries with reason, strikes and expiry, each with a **release** button. Attacker cards have **jail 60m** for a manual ban.

Rollout order: Detect → tune (§10) → Enforce with only traversal, command injection, code injection and protocol enforcing → then SQLi and XSS → bots and rate limiting last.

## 7b. Custom rules (virtual patching)

On **Custom Rules**, add regex rules per profile:
- **id**: 990000–999999
- **name**
- **pattern**: case-insensitive, matched against normalised input
- **severity**: critical, error, warning or notice
- **target**: any, path, args, headers or body
- an on/off switch

Example: block a vulnerable `debug` parameter until the code is fixed. Use pattern `^1$`, target `args`, severity critical. Or, more precisely, use target `any` with pattern `debug`. Invalid regexes are refused when you save.

---

## 8. Profiles: default vs per-site settings

- The **Default profile** is shared by every site that has "own rule settings" switched off. That's the default for new sites.
- Turn on **own rule settings** on a site card, or click "Give it its own settings" on the Modules page. The site gets a **custom profile**, copied from the default at that moment.
- On **Detection Modules** and **Web Honeypots**, pick the profile in the **profile** dropdown. If a site still follows the default profile, its settings are read-only and the Save button is disabled.
- Switch "own rule settings" off again and the site goes back to the default profile. Its custom profile is kept in case you switch back.

Typical setup: tune the **Default** profile on the demo shop, and use custom profiles only for sites with special needs. For example, a forum that legitimately accepts HTML can have XSS at PL1 and weight 0.5.

---

## 9. Web honeypots

Decoy paths that **no legitimate user ever visits**. Any hit is a strong reconnaissance signal.

| Default decoy | What the attacker gets (all fake) |
|---|---|
| `/admin` | Staff login. Every POST fails after a **3 s delay** |
| `/wp-login.php` | WordPress login, slow fail |
| `/phpmyadmin` | phpMyAdmin login, slow fail |
| `/.env` | Environment file with decoy DB password, AWS keys and Stripe key |
| `/.git/config` | Git config with a decoy deploy token |
| `/backup.sql` | MySQL dump with decoy users, bcrypt-looking hashes and API keys |
| `/api/v1/users` | JSON user list with decoy tokens |
| *(any custom path)* | "Index of" directory listing with tempting file names |

Behaviour:
- Matching is case-insensitive, on the exact path or anything below it (`/admin` also catches `/admin/login`).
- The **WAF answers the request itself**. Nothing reaches your site.
- The event gets +5 (rule 990100), `honeypot=true`, the decoy path, and the IP is tagged **honeypot-touched**.
- Honeypot hits are **always** sent to the webhook, whatever the verdict filter.

Managing decoys: **Web Honeypots →** arm/disarm switch, add a path (e.g. `/old-backup.zip`, `/server-status`, `/actuator/env`, `/config.php.bak`), remove with ×, then **Save**.

Tips:
- Pick decoys that **don't exist** on the real site. A decoy hides the real path.
- Advertise them: add `Disallow: /backup.sql` lines to your real `robots.txt`. Scanners read it and walk straight in.
- Honeypot "secrets" are fake. If you ever see a decoy key (e.g. `AKIAHONEYPOT7EXAMPLE`) used anywhere, that's a canary showing someone harvested it.
- **Port honeypots** (SSH/Telnet/SMB) belong on a **separate, isolated machine**: Cowrie, Dionaea or T-Pot on a cheap VPS with no route to your real systems. Never open fake ports on production.

---

## 10. Tuning workflow: from noisy to trustworthy

This is how professional teams roll out a WAF. Follow it for every new site.

1. **Attach in Detect mode** with the **Default profile at PL1, threshold 5**.
2. **Generate normal traffic:** browse every page, submit every form, log in and out, use search with realistic text and run your site's API clients. Do it yourself or let real users do it for a few days.
3. **Hunt false positives:** Live Feed → filter **Suspicious** and **Would block**. For each one that is **your own legitimate traffic**:
   - Open it and note the rule ID and location (e.g. `942430 ARGS:comment`).
   - Decide on a fix: lower that module's paranoia, reduce its weight, raise the threshold, or allow-list a trusted IP (your monitoring, CI).
   - Prefer the **narrowest** change, and keep a note of why.
4. **Attack it** (§11) and confirm the real attacks still score **≥ threshold**.
5. **Repeat** steps 2–4 until legitimate traffic is consistently clean and attacks are consistently would-block.
6. **Raise paranoia** one level at a time if you want tighter coverage, then repeat the cycle.
7. **Wire up the SIEM** (§14) so alerts reach you without watching the dashboard.
8. Switch to **Enforce** (§7a), keeping noisy modules' **enforce** switch off at first. Start with the ones that have zero false positives (usually traversal, command injection, code injection and protocol).

**Signs you're ready:** for a full week of normal use, legitimate requests are 100% clean, every playground preset is WOULD BLOCK (except "Normal product search" and "Missing user-agent"), and every honeypot hit comes from someone who isn't you.

---

## 11. Attacking it: playground and real tools

### Attack Playground

1. Choose a **target site** (attached sites only).
2. Click a **preset** (SQLi, XSS, Traversal, CMDi, Bot, Honeypot, Clean), or craft your own:
   - **method**, **path**, **query string** (raw, e.g. `q=' OR 1=1 --`)
   - **form body** for POST (`a=1&b=2`; URL-encode `&` inside values as `%26`)
   - **user-agent**: blank = a normal browser, `-` = no header (triggers 920320)
   - **simulated source IP**: shuffle picks a known-bad public IP. Blank = your IP.
3. **Fire through WAF.** You'll see the verdict, the score against the threshold, each rule with the exact matched fragment, and **what the site sent back**: rendered in a sandbox (scripts disabled) and as raw HTML.
4. **Fire full attack burst** sends about 20 presets from random attacker IPs, which fills the Feed, Attackers and Stats.
5. For GET requests, **open in a real browser tab** sends the attack from your own browser through the real proxy.

Playground requests go through exactly the same pipeline as real traffic, marked `source: playground`.

### Real tools (from your own machine)

Replace `<WAF>` with `https://<your-app-host>/api/s/acme/` (shown on the Sites card).

```bash
# SQL injection
sqlmap -u "<WAF>search?q=drill" --batch --level 2

# Web vulnerability scan (bot + honeypot modules light up)
nikto -h <WAF>

# Directory brute force (walks into honeypots)
gobuster dir -u <WAF> -w /usr/share/wordlists/dirb/common.txt
ffuf -u <WAF>FUZZ -w /usr/share/wordlists/dirb/common.txt

# Manual payloads: keep ../ intact
curl --path-as-is "<WAF>files?name=../../../../etc/passwd"
curl "<WAF>ping?host=1.1.1.1%3B%20id"
curl -X POST "<WAF>login" -d "username=admin'--&password=x"

# Rate-limit test (with the limit set to e.g. 10/60s)
for i in $(seq 1 15); do curl -s -o /dev/null "<WAF>"; done
```

**Evasion practice:** try double URL-encoding (`%2527`), HTML entities, mixed case (`UnIoN SeLeCt`), comments (`UNION/**/SELECT`), and whitespace tricks. See which ones normalisation catches and which ones get through. That's how WAF bypasses are found and rules improved.

> Only attack sites you own or are explicitly authorised to test. Unauthorised scanning is illegal in most countries.

---

## 12. Reading an event

Click any Feed row (or open `/events/<id>`):

- **Header:** method, path and query, time, site, latency, upstream HTTP status, source (proxy/playground), verdict badge, honeypot tag.
- **Anomaly score:** e.g. `15 / 5`.
- **Source:** IP (click it to see the attacker), country, IP tags (`honeypot-touched`, `scanner`) and tools detected.
- **Explanation:** a plain-language description of each attack class that fired, plus what enforcement *would* have done.
- **Detections tab:** each rule with its ID, name, module, severity, **location** (`ARGS:q`, `ARGS_POST:username`, `REQUEST_PATH`, `REQUEST_HEADERS:user-agent`, `REMOTE_ADDR`…), **matched fragment** (after normalisation) and points.
- **Raw tab:** the reconstructed HTTP request (cookies and auth headers hidden) and the rate-limit window counter.
- **SIEM event tab:** exactly what is exported or sent to your SIEM.
- **Copy as curl:** replays the request (handy for re-testing after tuning). **Export JSON** downloads the SIEM event.

Stored limits: the body is kept up to 4 KB and each header up to 512 characters.

---

## 13. Attackers and stats

**Attackers** groups all non-clean events by IP. You get total score (the ranking), max score, would-block/suspicious/honeypot counts, modules triggered, tools, sites hit, first and last seen. Click a card to see a timeline of every request from that IP, with links to each event. The jail panel above the cards shows who is banned right now.

**Threat Stats**: stacked traffic over time (clean/suspicious/would-block), attacks by module, top payload fragments (what attackers actually send), top targeted paths, attacks per site and top countries. It uses up to the latest 10,000 events in the chosen range.

Retention: events are deleted automatically **30 days** after they're recorded. Use the bin icon on the Live Feed to clear events manually (optionally for one site).

---

## 14. SIEM integration: Wazuh, Splunk, Elastic, webhooks

### Event format (ECS style)

Each request becomes one JSON event. Key fields:

| Field | Example |
|---|---|
| `@timestamp` | `2026-12-12T04:44:40.37Z` |
| `event.id` / `http.request.id` | matches the dashboard and the `x-request-id` header |
| `event.kind` | `alert` (non-clean) or `event` |
| `event.action` | `clean` / `suspicious` / `would_block` |
| `event.severity` | 1 clean · 4 suspicious · 8 would block · 10 honeypot |
| `observer.product` | `WAF Lab` (used by the Wazuh rules) |
| `source.ip`, `source.geo.country_iso_code` | `185.220.101.34`, `DE` |
| `http.request.method`, `url.path`, `url.query`, `user_agent.original` | |
| `http.response.status_code` | upstream status |
| `rule.id`, `rule.name`, `rule.category` | the first rule matched |
| `waf.site`, `waf.verdict`, `waf.anomaly_score`, `waf.threshold` | |
| `waf.honeypot`, `waf.honeypot_path` | |
| `waf.modules` | comma list, e.g. `bot,sqli` |
| `waf.tools` | comma list, e.g. `sqlmap` |
| `waf.rule_ids`, `waf.rule_names`, `waf.matched`, `waf.locations` | all matched rules, flattened to strings for SIEM decoders |
| `tags` | `waf-lab`, site, `honeypot`, `module:<x>` |

The full sample is on the **SIEM & Wazuh** page.

### Wazuh: install the rule pack

1. **SIEM & Wazuh → download** `waf_lab_decoders.xml` and `waf_lab_rules.xml`.
2. On the **Wazuh manager**:
   ```bash
   sudo cp waf_lab_decoders.xml /var/ossec/etc/decoders/
   sudo cp waf_lab_rules.xml   /var/ossec/etc/rules/
   sudo chown wazuh:wazuh /var/ossec/etc/decoders/waf_lab_decoders.xml /var/ossec/etc/rules/waf_lab_rules.xml
   sudo systemctl restart wazuh-manager
   ```
   The decoder file holds two sibling `<decoder>` blocks, which is normal for Wazuh but means it's not a single-root XML document. Don't run it through a generic XML validator.
3. Rule IDs 100200–100210 must not clash with your other custom rules. Renumber them if they do.

| Rule | Level | Fires on | MITRE |
|---|---|---|---|
| 100200 | 0 | any WAF Lab event (base, silent) | — |
| 100201 | 5 | suspicious | — |
| 100202 | 10 | would block | T1190 |
| 100203 | 12 | honeypot hit | T1595.003 |
| 100204 | 12 | scanner tool detected | T1595.002 |
| 100205 | 10 | SQL injection | T1190 |
| 100206 | 10 | XSS | T1189 |
| 100207 | 10 | path traversal | T1083 |
| 100208 | 12 | command injection | T1059 |
| 100209 | 7 | rate limit | T1110 |
| 100210 | 13 | 5+ would-block from the same IP within 2 min | T1190 |

### Wazuh: get events in

**Route A: export + log file (available now)**
1. **Download events.jsonl** (last 10,000 events, optionally for one site).
2. Copy it to the agent or manager host, e.g. `/var/log/waf-lab/events.jsonl`.
3. Add to `ossec.conf`:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/waf-lab/events.jsonl</location>
   </localfile>
   ```
4. Restart the agent. Wazuh only reads **new lines appended** to the file, so append (`cat new.jsonl >> events.jsonl`) rather than overwriting.

**Quick rule test:** `sudo /var/ossec/bin/wazuh-logtest`, then paste one line from the JSONL file. You should see rule 100202 or 100203 match.

**Route B: syslog to the manager (not built yet)**
```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>tcp</protocol>
  <allowed-ips>WAF_PUBLIC_IP/32</allowed-ips>
</remote>
```
Events will arrive as `waf-lab: {json}`, and the included decoder handles that format. Your manager must be reachable from the internet.

**Route C: agent tails the live event log (available now with Docker)**: the backend appends every event to `./data/logs/events.jsonl` (rotates at 50 MB, keeps 3). Point the agent's `localfile` at it. This is the most common production setup. See `docs/LOCAL_SETUP.md` §8.

**Route D: webhook relay (available now):** point the webhook at a small relay (Logstash, Fluent Bit, n8n) that writes to a file the Wazuh agent tails.

### Webhook (any SIEM / automation)

1. **SIEM & Wazuh → outgoing webhook.** Enter an `https://` URL, choose **Suspicious or worse** or **Would block only**, switch it **on**, then **Save**.
2. **Send test event** posts a sample sqlmap attack (tagged `test-event`) and reports the HTTP status.
3. Each qualifying event is POSTed as JSON (one event per request, 5 s timeout, no retries). Honeypot hits are always sent.
4. Private/internal URLs are refused.

Examples:
- **Splunk HEC:** HEC expects `{"event": …}` with an `Authorization: Splunk <token>` header, so put a small relay in between (n8n, a Lambda, or a Logstash `http` input with a Splunk output). Native HEC isn't built yet.
- **Elastic / OpenSearch:** use a Logstash `http` input → `elasticsearch` output. The ECS-style fields map directly.
- **Graylog:** GELF HTTP or Raw HTTP input.
- **Testing:** webhook.site or a RequestBin URL.

---

## 15. Go-live checklist: pointing it at your site

> **Scope.** WAF Lab runs locally in Docker and reaches each site through a path (`http://localhost:8080/api/s/<slug>/`), not your own domain. It's ideal for learning, tuning and defending a site or API you route through it. A real DNS cut-over (`xyz.com` → WAF) would need host-based routing and HTTPS on a public server.

### A. Start the WAF
1. Follow `docs/LOCAL_SETUP.md` (`./scripts/init-env.sh`, then `docker compose up -d --build`).
2. Sign in and change the owner password straight away.

### B. Attach the site
4. **Sites → Attach a site** with your origin's public URL.
5. Copy its **WAF address**: `https://<waf-host>/api/s/<slug>/`.
6. Browse it through the WAF and check that pages, forms and logins work (see the path caveat in §5).

### C. Lock the origin
7. Add the **origin token check** to the origin (§6), then reload the web server.
8. Check: direct origin URL → **403**. WAF address → **works**.
9. Hide the origin (§6 Layer 3). Change its IP if it has ever been public.

### D. Route traffic
10. Send real users or clients to the WAF address. Some ways to do it:
    - API clients / mobile apps: change their base URL to the WAF address.
    - Websites: link to it, or put a redirect on `xyz.com` → WAF address (works for simple sites).
    - Full DNS cut-over (`xyz.com` → WAF) needs host-based routing on a public server (not built).

### E. Tune
11. Run the **tuning workflow** (§10) for at least a few days of real traffic.
12. Allow-list your monitoring, uptime checker and CI IPs if they trigger rules.

### F. Monitor
13. Install the **Wazuh pack** and wire up an event route (§14), or set the **webhook**.
14. Make sure a level-12+ alert (honeypot, scanner, command injection) actually reaches you.
15. Set a habit: check **Attackers** weekly and export events monthly if you want more than 30 days of history.

### G. Defend (beyond the WAF)
16. Fix whatever the WAF keeps catching. The top payload/path lists show where attackers focus.
17. Patch the CMS, plugins and libraries. Use parameterised queries and output encoding.
18. Put SSH/admin ports behind a VPN or IP allow list, and run port honeypots only on a separate box.
19. Use a CDN or provider DDoS protection for volumetric attacks.

### Pre-flight checklist
- [ ] Owner password changed from the generated one
- [ ] Site attached, pages working through the WAF address
- [ ] Origin rejects requests without `X-WAF-Origin-Token` (verified 403)
- [ ] Origin IP not discoverable (no DNS, rotated IP, no email from origin)
- [ ] Legitimate traffic clean for 7 days at PL1/threshold 5
- [ ] All attack presets → WOULD BLOCK
- [ ] Switched to **Enforce** and re-tested: attacks get 403, honeypot visitors are jailed
- [ ] Honeypots armed and advertised in robots.txt
- [ ] SIEM receiving events, test alert seen
- [ ] Monitoring/CI IPs allow-listed only if necessary

---

## 16. Running it yourself from GitHub

### Push to GitHub
In the Emergent chat: **+ → Save to GitHub** (or the **Save** button). Then **Connect GitHub**, pick a new or existing repo and a branch, and click **Save**. Requires a paid plan. `.env` files, `node_modules` and database data are **not** pushed.

### Project layout
```
backend/
  server.py        # FastAPI app: WAF proxy (/api/s/...), owner APIs, startup seed
  waf_engine.py    # normalisation, rules, scoring, rate limit, geo, honeypot matching
  demo_shop.py     # Acme Supplies (simulated vulnerabilities)
  honeypots.py     # fake decoy content
  siem.py          # ECS mapping, Wazuh decoder/rules, playground presets
  clerk_auth.py    # sign-in token verification
  requirements.txt
frontend/
  src/pages/       # Feed, Attackers, Stats, Playground, Modules, Honeypots, Sites, Integrations, Guide
  src/components/  # EventInspector, SOC UI kit, layout, auth
docs/USER_MANUAL.md
```

### Run it locally with Docker
Everything (prerequisites, secrets, build, first run, Wazuh, backups, troubleshooting) is in **`docs/LOCAL_SETUP.md`**. In short:
```bash
git clone https://github.com/<you>/<repo>.git waf-lab && cd waf-lab
./scripts/init-env.sh          # creates .env with random secrets, prints the admin password
docker compose up -d --build   # http://localhost:8080
```

---

## 17. Known limitations and roadmap

### Current limitations
- **Path-based site addresses.** Sites live at `/api/s/<slug>/`, so absolute links and domain-bound cookies may break. Upstream cookies are re-scoped to their own site path.
- Rate-limit counters are in memory and reset on restart. Jail entries are stored in the database.
- Country lookup uses ip-api.com's free tier (about 45 lookups/min, cached), so it's approximate and may show `??`.
- Stored bodies are capped at 4 KB, headers at 512 characters. Stats use the latest 10,000 events.
- Webhook: a single attempt, no retries.
- Upstreams must be public addresses. Private and LAN addresses are refused (SSRF protection), so local test apps can't be attached.
- No CAPTCHA / JavaScript challenge action. Enforcement is block or jail.
- Honeypot and demo-shop content is fixed sample data.
- The dashboard is served over plain HTTP in Docker (bound to localhost by default).

Fixed in this version: client IP spoofing through `X-Forwarded-For` (only the trusted proxy's hop is believed), DNS rebinding (the connection is pinned to the checked IP), cookie leakage between attached sites, and inspection of executable MySQL comments.

### Possible next steps
- Live syslog to Wazuh (TCP/TLS), native Splunk HEC and Elastic connectors
- Import OWASP CRS / ModSecurity rule files
- JavaScript / CAPTCHA challenge action
- Host-based routing (`xyz.com` → upstream) for a real DNS cut-over
- Email/Slack alerts, and a Cowrie/T-Pot port-honeypot companion on an isolated VM

---

## 18. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "Access refused" after sign-in | Another account claimed ownership first. Ask the agent to reset the owner record. |
| WAF address gives **503 Site detached** | Turn the site's attach switch back on. |
| **404 Unknown site** | The slug in the URL doesn't match any site. Check the Sites card. |
| **502 Bad Gateway** | The upstream is down, too slow (>15 s), or resolves to a private IP. Test the upstream URL directly. |
| "Private or internal addresses are refused" | The upstream or webhook resolves to a private range. Use a public address. |
| Site loads but styles/links broken | Absolute links escape the `/api/s/<slug>/` prefix (§5 caveat). |
| Login on the proxied site doesn't stick | Cookie domain or sandbox isolation from path-based addressing (§17). |
| Settings don't seem to apply | The site follows the **Default** profile while you edited its own, or you forgot **Save**. Check the profile dropdown and the "own rule settings" switch. |
| Save button greyed out | The selected site uses the default profile. Click "Give it its own settings" or edit **Default**. |
| Attack shows CLEAN | Module off, paranoia too low, weight 0, the IP is allow-listed, or the payload genuinely evades the rules. Open the event to check. |
| `../` attack not detected with curl | curl collapses `../` unless you add `--path-as-is`. Or put it in a parameter instead. |
| Country shows `??` | Geo lookup rate-limited or failed. Retry later. |
| `ZZ / Private` country | Request came from a private or loopback IP (internal test). |
| Webhook test fails | Check the URL is public and accepts POST JSON, and look at the HTTP status in the toast. |
| Wazuh shows nothing | Rules not loaded (`wazuh-logtest` to check), file overwritten instead of appended, or a rule ID clash. |
| Feed not updating | Check it isn't **paused**, and the site selector isn't filtering. |

---

## 19. Reference: rule IDs, verdicts, API

### Verdicts
| Verdict | Condition | Enforce-mode action |
|---|---|---|
| CLEAN | score = 0 | allow |
| SUSPICIOUS | 0 < score < threshold | allow + log (or challenge) |
| WOULD BLOCK | score ≥ threshold | 403 / jail |
| Honeypot | decoy path (+5, always answered by the WAF) | jail the IP |

### Rule ID ranges (CRS-aligned)
`910xxx` IP/geo · `912xxx` rate limit · `913xxx`/`920xxx` bots and protocol · `930xxx`/`931xxx` traversal/inclusion · `932xxx` command injection · `941xxx` XSS · `942xxx` SQLi · `990100` honeypot.

### Defaults
Paranoia 1 · threshold 5 · weights 1.0 · rate limit 60/60 s · honeypots armed (7 decoys) · retention 30 days.

### API (all under `/api`)
Public:
- `ANY /s/{slug}/{path}`: the WAF proxy
- `GET /integrations/wazuh/waf_lab_rules.xml` and `/waf_lab_decoders.xml`

Owner (Bearer token):
- `GET /me`
- `GET|POST /sites` · `PATCH|DELETE /sites/{slug}` (`name`, `upstream`, `attached`, `use_default_profile`)
- `GET|PUT /settings/{default|slug}` · `GET /rules`
- `GET /events?site=&verdict=&ip=&q=&honeypot=&since=&limit=` · `GET /events/{id}` · `DELETE /events?site=`
- `GET /attackers?site=` · `GET /attackers/{ip}` · `GET /stats?site=&hours=`
- `GET /playground/presets` · `POST /playground/fire` · `POST /playground/burst`
- `GET|PUT /integrations/webhook` · `POST /integrations/webhook/test` · `GET /integrations/schema`
- `GET /export/events.jsonl?site=&verdict=`

---

## 20. Glossary

- **WAF:** Web Application Firewall. Inspects HTTP traffic for application-layer attacks.
- **Reverse proxy:** a server that receives client requests and forwards them to a backend on the client's behalf.
- **Origin:** the real web server behind the WAF.
- **Upstream:** the address the WAF forwards to (the origin's URL).
- **Anomaly scoring:** adding up points from many weak or strong signals, then deciding against a threshold (instead of blocking on the first match).
- **Paranoia level:** how aggressive the rule set is. Higher = more coverage and more false positives.
- **False positive:** legitimate traffic flagged as an attack. **False negative:** an attack that's missed.
- **Normalisation:** decoding and canonicalising input so encoded payloads look like their plain form.
- **Honeypot:** a decoy that only attackers touch. Any interaction is suspicious.
- **SIEM:** Security Information and Event Management (Wazuh, Splunk, Elastic). Collects, correlates and alerts.
- **ECS:** Elastic Common Schema, a standard set of field names for security events.
- **MITRE ATT&CK:** a catalogue of attacker techniques (e.g. T1190 Exploit Public-Facing Application).
- **SSRF:** Server-Side Request Forgery. Tricking a server into making requests to internal systems.
- **Defence in depth:** layering several independent controls so one failure isn't fatal.
       
