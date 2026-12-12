# WAF Lab: PRD

## Original problem
Build a modular WAF for learning: website on xyz.com, WAF in front, all traffic through the WAF, web honeypots. Refine the plan with industry practice. The approved plan covers a detachable WAF, per-site profiles, log-only mode, SIEM/Wazuh export and a demo victim shop.

## Architecture
- FastAPI backend: `server.py` (proxy `/api/s/{slug}/*`, owner APIs), `waf_engine.py` (normalisation, CRS-style rules, anomaly scoring, rate limit, geo through ip-api.com), `demo_shop.py` (simulated vulnerabilities), `honeypots.py` (fake decoy content), `siem.py` (ECS mapping, Wazuh decoders/rules, playground presets), `clerk_auth.py`.
- MongoDB: sites, profiles (default + site:<slug>), events (TTL 30d), ip_tags, owner, integrations.
- React dashboard with a dark SOC look: Live feed + inspector, Attackers, Stats, Playground, Modules, Honeypots, Sites, SIEM & Wazuh, Setup Guide.
- Auth: Emergent-managed Clerk (email). The first account to sign in becomes the single owner and every other account is refused.

## Implemented (2026-12-12)
- Reverse proxy with attach/detach, public-only upstreams (SSRF check), origin token header, and a locked demo origin (403 on direct access)
- 7 modules with on/off, paranoia, weight, threshold, rate limit, IP/CIDR allow/block, country block
- Web honeypots (7 default decoys, editable), slow-fail fake logins, IP tagging
- Playground with 21 presets, a simulated source IP and a full burst
- ECS JSON events, JSONL export, Wazuh pack (rules 100200–100210 with MITRE tags), webhook with test event
- Proxied responses sandboxed with CSP, so reflected XSS can't reach the dashboard session. CORS no longer sends credentials. The Authorization header is forwarded to upstreams.

## Backlog
- P0: trust only the ingress-appended X-Forwarded-For hop; pin DNS between the upstream check and the connection (rebinding)
- P1 (phase 2): enforcement modes (block/challenge/jail), tarpit, syslog to Wazuh, Splunk HEC/Elastic, CRS rule import, edit a site's upstream in the UI, per-site cookie path isolation
- P2 (phase 3): self-hosted container, custom domains, email/Slack alerts, port-honeypot guide
