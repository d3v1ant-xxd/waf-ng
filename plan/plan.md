# WAF Lab: a detachable, modular web application firewall

A standalone WAF that sits in front of any website you attach to it. You can detach it and point it at another site at any time. It ships with a demo shop to attack, fake "juicy" honeypot pages, and a private dashboard showing what each module detected.
Its events use a standard format that can be sent to SIEM tools such as Wazuh, so you can practise how a real security operations centre (SOC) works.

## Refining the original idea (industry view)

- **The "hidden subdomain" part needs correcting.** A WAF isn't hidden. It's a **reverse proxy** at the public address: `xyz.com` resolves to the WAF (as with Cloudflare, AWS WAF, and ModSecurity/Coraza on Nginx). What stays hidden is the **origin**, the real web server. It has no public DNS name. Its firewall only accepts the WAF's IPs, and it can also require a shared secret header or mutual TLS. Otherwise attackers can find the origin IP (through old DNS records, certificate logs or email headers) and bypass the WAF.
- **Modular means two things:**
  1. **Detachable from the website.** The WAF knows nothing about the site behind it except an "upstream" address. Switching sites means changing that address, with no changes to the site's code. Cloudflare and AWS WAF work the same way.
  2. **Pluggable rule modules.** Each detection module is an independent stage in a pipeline and adds to an **anomaly score**, following the OWASP Core Rule Set (CRS) approach. Modules can be switched on, switched off or tuned separately.
- **Detection-only mode first is standard practice.** Real rollouts start in log-only mode to tune out false positives. This lab uses log-only mode exclusively.
- **Honeypots:** real port honeypots (Cowrie, Dionaea, T-Pot) belong on a separate, isolated machine, never on the production server. On this hosting only web traffic is possible, so the lab uses **web honeypots**: decoy paths that legitimate users never visit.
- **Not covered by a WAF:** network-level DDoS, insecure application code, patching and authentication. A WAF is one layer of defence in depth.

## Connecting to SIEM tools (Wazuh and others)

Yes, this is possible, and it's how WAFs are run in industry: the WAF detects, and the SIEM collects, correlates and alerts.

- **Event format:** every detection becomes one structured JSON event. It holds a timestamp, client IP, country, method, path, verdict, anomaly score, rules matched (ID, category, severity), the payload fragment, user-agent, the site it was attached to, and a request ID. Field names follow the Elastic Common Schema (ECS) style, so most SIEMs understand them without much mapping.
- **Wazuh routes:**
  - **Wazuh agent reading a log file (most common):** the WAF writes JSON lines to a log file, and the agent's `localfile` setting with `log_format json` picks them up. This needs the WAF running on a machine where you can install the agent, so it applies once you self-host the WAF (phase 3).
  - **Syslog forwarding to the Wazuh manager:** the WAF sends each event to your Wazuh manager's remote syslog listener (port 514, TCP). Your manager must be reachable from the internet and must allow this host's address.
  - **Pull or export:** you download events as a JSON-lines file and load them into Wazuh (or any SIEM) by hand.
- **Ready-made Wazuh rule pack:** a downloadable decoder and rules file that maps WAF events to Wazuh alerts. Levels go from low for "Suspicious", to high for "Would block", to critical for honeypot hits and scanner tools. Each rule is tagged with its MITRE ATT&CK technique, for example T1190 "Exploit Public-Facing Application".
- **Other SIEMs** use the same events: Splunk (HTTP Event Collector), Elastic/OpenSearch, Graylog, or any tool that accepts a webhook.

## Who it's for

The owner, a single person learning web security, who attaches websites, attacks them and reviews the results, optionally inside their own Wazuh setup. Anyone who visits an attached site is treated as untrusted traffic.

## Core features and experience

**1. Sites (attach and detach)**
- A **Sites** page lists the websites the WAF can protect. Each has a name, an upstream address (any public URL), and an on/off "attached" switch.
- **Attach:** traffic to that site's WAF address is inspected and then forwarded to the upstream. **Detach:** the WAF stops forwarding to it, and the site behind is untouched.
- Rule settings, IP lists and honeypots are applied **per site**, with a shared default profile. Moving to a new site keeps all your tuning.
- The built-in **Demo shop ("Acme Supplies")** is just the first attached site. It has search, product pages, login, contact and file-viewer pages that are deliberately unfiltered. It can be detached like any other site.
- Each attached site gets its own address on the WAF, for example `<waf-address>/s/acme/...`.
- The setup guide explains the industry equivalent: point your domain's DNS at the WAF and lock your server so it only accepts WAF traffic.

**2. WAF engine: switchable modules with anomaly scoring**
Each module has on/off, a paranoia level (1–4) and its own score weight:
- **SQL injection:** `' OR 1=1`, `UNION SELECT`, comment tricks and time-based payloads, checked after URL, double-URL, entity and case decoding.
- **XSS:** `<script>`, event handlers, `javascript:` URIs and encoded variants.
- **Path traversal:** `../`, `%2e%2e%2f`, and attempts at `/etc/passwd` or `win.ini`.
- **Command injection:** shell metacharacters combined with commands (`cat`, `wget`, `curl`, `nc`).
- **Rate limiting:** requests per IP per time window. Going over is recorded as "would ban".
- **Bad bot / scanner detection:** sqlmap, nikto, nmap, gobuster, wpscan and Burp fingerprints, plus odd or missing headers.
- **IP and country lists:** allow lists, block lists and country rules, recorded as policy hits.
- Each request gets a verdict, **Clean**, **Suspicious** or **Would block**, with every rule matched and the exact payload fragment.

**3. Mode: log-only, always**
- No traffic is stopped. Attacks reach the attached site, so you can see their effect next to the detection.

**4. Web honeypots (per site, switchable)**
- Decoy paths: `/admin`, `/wp-login.php`, `/phpmyadmin`, `/.env`, `/.git/config`, `/backup.sql`, `/api/v1/users`.
- They serve believable fake content, such as fake credentials, fake database dumps, and an admin login that always "fails slowly".
- The WAF answers these paths itself, so nothing reaches the attached site. Every hit is logged in full, and the IP is tagged **Honeypot-touched**.

**5. SIEM integration (phase 1 part)**
- An **Integrations** page with:
  - the event format reference,
  - a download of events as JSON lines,
  - a download of the Wazuh decoder and rules pack,
  - an outgoing **webhook** (any URL) with a "send test event" button.

**6. Private dashboard (owner only, email login)**
- **Live feed:** requests streaming in, colour-coded by verdict and filterable by site.
- **Request detail:** the raw request, the decoded payload, the rules matched with their scores, and a plain-language explanation of the attack.
- **Attackers view:** IPs ranked by score, with country, tools detected, honeypot activity and a timeline.
- **Module settings:** per site or default profile, with thresholds, rate limits, and IP and country lists.
- **Stats:** attacks by type and by site, top targeted paths, top payloads, and traffic over time.
- **Attack playground:** one-click sample payloads per category, fired at any attached site.

## User flow

1. The owner signs in to the dashboard with their email.
2. On the Sites page the demo shop is already attached. Optionally, they add another site by its URL and attach it.
3. They attack a site through its WAF address, manually, with tools like sqlmap or nikto, or from the playground.
4. Requests appear in the live feed with verdicts. Opening one shows which modules fired and why.
5. They tune modules, repeat the attack, and compare the results.
6. Optionally, they download the Wazuh rule pack and events, or set up a webhook, and watch the same attacks show up as alerts in their own SIEM.
7. When finished, they detach the site and attach a different one. The settings carry over.

## UI/UX feel

A dark security-operations-centre console: dense, monospace payload views, green, amber and red verdict colours, a live-updating feed, ranked attacker cards, and a clear Sites panel with attach and detach toggles. The demo shop looks like a plain, believable small store, so it's clearly the "victim".

## Implementation phases

**Phase 1 (MVP, built now)**
- A standalone WAF proxy with a Sites page: attach or detach any upstream website, with per-site settings
- Demo shop as the first attached site
- All seven detection modules in log-only mode with anomaly scoring
- Web honeypots with fake data and full logging
- Owner-only dashboard: live feed, request detail, attackers view, settings, stats and playground
- SIEM basics: standard event format, JSON-lines export, Wazuh decoder and rules pack, generic webhook

**Phase 2**
- Live forwarding to a Wazuh manager over syslog (TCP, optionally TLS), plus Splunk HEC and Elastic connectors
- Optional enforcement mode per module (block, challenge or jail), with automatic bans for honeypot visitors and rate-limit offenders
- "Tarpit" slow responses that waste attackers' time
- Import rules written in OWASP CRS / ModSecurity format

**Phase 3**
- A self-hostable WAF package (a single container) to run on your own server or VPS, in front of a real domain, so you can use the Wazuh agent log-file route directly
- Custom domains per site, plus a guide to locking the origin so it accepts WAF traffic only
- Alerts by email or Slack, plus a guide to running real port honeypots (Cowrie/T-Pot) on an isolated machine

## Assumptions

- On this hosting, each attached site is reached through a WAF path (`/s/<site>/...`), not its own domain. External sites that use absolute links or strict cookie and domain rules may partly break until custom domains arrive in phase 3.
- Attaching a site you don't own, and attacking it, is your responsibility. The setup guide asks you to only attach sites you control.
- Upstream addresses must be public URLs. Private or internal addresses (localhost, 10.x, 192.168.x) are refused, to prevent the WAF from being used to reach internal systems.
- Live syslog forwarding to Wazuh is in phase 2, because it needs your Wazuh manager to be reachable from the internet. Phase 1 covers Wazuh through the rule pack, exports and webhook.
- Log-only is the only mode in phase 1, so rate-limit, IP-ban and country rules record "would block" without stopping anyone.
- The first email to sign in becomes the single owner. Any other account is refused.
- Country is looked up from the client IP using a free IP-to-country database, so it's approximate.
- Default settings: paranoia level 1, anomaly threshold 5, rate limit 60 requests per minute per IP, logs kept for 30 days.
- All honeypot "secrets" and demo shop content are fake, editable sample data.
