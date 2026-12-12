# WAF Lab: Local Setup on Linux (Docker)

This guide gets WAF Lab running on your own Linux machine in Docker, step by step. It takes about 10 minutes, most of it the first build.

What you get:

```
your browser / sqlmap / nikto
        │  http://localhost:8080
        ▼
┌───────────────────┐   /api/*    ┌────────────────────┐        ┌───────────┐
│ frontend (nginx)  │ ──────────▶ │ backend (WAF Lab)  │ ─────▶ │ mongo     │
│ dashboard + proxy │             │ inspect/score/log  │        │ internal  │
└───────────────────┘             └─────────┬──────────┘        └───────────┘
   172.28.0.20 (only trusted proxy)         │ writes
                                            ▼
                                  ./data/logs/events.jsonl  ──▶ Wazuh agent (optional)
```

- **frontend**: nginx serves the dashboard and passes `/api/*` (the WAF addresses and the dashboard API) to the backend.
- **backend**: the WAF engine. It runs as a non-root user with a read-only filesystem, no Linux capabilities and no privilege escalation.
- **mongo**: the database. It sits on an internal-only network with a password and is never published to your machine.

---

## 1. Prerequisites

| Need | Check | Install (Ubuntu/Debian) |
|---|---|---|
| Docker Engine 24+ | `docker --version` | https://docs.docker.com/engine/install/ubuntu/ |
| Docker Compose v2 | `docker compose version` | included with Docker Engine (plugin `docker-compose-plugin`) |
| git | `git --version` | `sudo apt install git` |
| openssl | `openssl version` | `sudo apt install openssl` |
| ~3 GB free disk, 2 GB RAM | | |

Fedora: `sudo dnf install docker-ce docker-compose-plugin git openssl` (after adding Docker's repo). Arch: `sudo pacman -S docker docker-compose git openssl`.

Let your user run Docker without sudo (then **log out and back in**):
```bash
sudo usermod -aG docker $USER
sudo systemctl enable --now docker
docker run --rm hello-world     # should print "Hello from Docker!"
```

---

## 2. Get the code

After pushing from Emergent (see §10), clone your repository:
```bash
git clone https://github.com/<you>/<your-repo>.git waf-lab
cd waf-lab
```
For a private repo, use a GitHub personal access token as the password, or `git clone git@github.com:<you>/<repo>.git` with an SSH key.

You should see `docker-compose.yml`, `backend/`, `frontend/`, `scripts/` and `docs/`.

---

## 3. Create your secrets

```bash
./scripts/init-env.sh
```
This writes `.env` (permissions 600) with random values and creates `data/logs/`. It prints your **dashboard password**, so copy it somewhere safe.

| Variable | What it is |
|---|---|
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | Dashboard owner login. Used **only on first start**, when no owner exists yet |
| `JWT_SECRET` | Signs session cookies. Changing it signs everyone out |
| `ORIGIN_SECRET` | Lock token for the built-in demo shop's origin |
| `MONGO_USER` / `MONGO_PASSWORD` | Database credentials (internal network only) |
| `WAF_UID` / `WAF_GID` | Your user and group IDs, so the backend can write `./data/logs` |
| `WAF_BIND` | `127.0.0.1` = this machine only (default, safest). `0.0.0.0` = reachable from your LAN |
| `WAF_PORT` | Host port for the dashboard and the WAF (default `8080`) |

To do it by hand instead: `cp .env.example .env`, edit every value, then run `mkdir -p data/logs`.

> Never commit `.env`. It's already in `.gitignore`.

---

## 4. Build and start

```bash
docker compose up -d --build
```
The first build takes 3–8 minutes (installing frontend packages). Then check the containers:
```bash
docker compose ps
```
All three containers should show **running**, with backend and mongo **(healthy)**. If one isn't, see §9.

Open **http://localhost:8080** and sign in with `admin` and the password printed in step 3.

Change the password straight away with the **key icon** at the top right (10+ characters).

---

## 5. First run (5-minute smoke test)

1. **Sites:** the demo shop "Acme Supplies" is attached. Click the external-link icon and the shop opens at `http://localhost:8080/api/s/acme/`.
2. **Try bypassing the WAF:** click the link on the demo shop card. You should get a **403**, because the origin only accepts WAF traffic.
3. **Attack Playground → Fire full attack burst.** The Live Feed, Attackers and Threat Stats fill up.
4. Attack from your terminal:
   ```bash
   curl -s "http://localhost:8080/api/s/acme/search?q=%27%20OR%201%3D1%20--" | head -5
   curl -s --path-as-is "http://localhost:8080/api/s/acme/files?name=../../../../etc/passwd" | grep root
   curl -s http://localhost:8080/api/s/acme/.env
   ```
5. Check the event log for Wazuh:
   ```bash
   tail -n 2 data/logs/events.jsonl | python3 -m json.tool | head -30
   ```
6. **Turn on blocking:** your `/.env` request in step 4 already put your IP in jail. In Detect mode that's only recorded, but in Enforce mode it would refuse everything you send. So first open **Attackers → jail** and **release** your IP (e.g. `172.28.0.1`). Then go to **Enforcement → Enforce (block) → Save policy** and repeat the first curl. You now get `403 Forbidden` and the feed shows **BLOCKED**. Request `/.env` again and your IP is **JAILED**: every request is slowed by the tarpit and refused. Release yourself on **Attackers → jail → release**.

> Your own requests come from the Docker gateway (e.g. `172.28.0.1`), so jailing it locks *you* out of the proxied shop (not the dashboard). Release it, or add your IP to the allow list while testing.

---

## 6. Day-to-day commands

```bash
docker compose ps                     # status
docker compose logs -f backend        # live backend logs (Ctrl+C to stop)
docker compose stop                   # stop (keeps data)
docker compose start                  # start again
docker compose down                   # remove containers (keeps data volume + ./data/logs)
docker compose up -d --build          # rebuild after pulling new code (git pull first)
```

**Reset the dashboard password** (if you forget it):
```bash
docker compose exec backend python reset_admin.py admin 'a-new-long-password'
```

**Back up and restore the database:**
```bash
source .env
docker compose exec -T mongo mongodump --username "$MONGO_USER" --password "$MONGO_PASSWORD" \
  --authenticationDatabase admin --db waf_lab --archive > waf-backup.archive
docker compose exec -T mongo mongorestore --username "$MONGO_USER" --password "$MONGO_PASSWORD" \
  --authenticationDatabase admin --archive < waf-backup.archive
```

**Wipe everything and start fresh** (deletes all events, settings and the owner):
```bash
docker compose down -v && rm -rf data/logs/*
```

---

## 7. Optional: open it to your LAN (e.g. attack from a Kali VM)

1. In `.env` set `WAF_BIND=0.0.0.0`, then run `docker compose up -d`.
2. From the other machine, use `http://<this-machine-ip>:8080/api/s/acme/`.
3. Open the port in your firewall only for that machine:
   ```bash
   sudo ufw allow from 192.168.56.0/24 to any port 8080 proto tcp
   ```
4. LAN clients show with their real IPs. Requests from this machine itself show as the Docker gateway.

Don't expose port 8080 to the internet. The dashboard is HTTP-only here, and this is a lab.

---

## 8. Optional: send events to Wazuh

The backend appends one ECS JSON event per request to `./data/logs/events.jsonl`. The file rotates at 50 MB and keeps 3 old files.

**A. Wazuh agent on this machine** (the most common setup):
1. Install the agent and point it at your manager: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/
2. Add this to `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/full/path/to/waf-lab/data/logs/events.jsonl</location>
   </localfile>
   ```
3. Restart the agent: `sudo systemctl restart wazuh-agent`

**B. Install the rule pack on the manager:**
```bash
curl -o waf_lab_rules.xml http://localhost:8080/api/integrations/wazuh/waf_lab_rules.xml
curl -o waf_lab_decoders.xml http://localhost:8080/api/integrations/wazuh/waf_lab_decoders.xml
sudo cp waf_lab_rules.xml /var/ossec/etc/rules/ && sudo cp waf_lab_decoders.xml /var/ossec/etc/decoders/
sudo chown wazuh:wazuh /var/ossec/etc/rules/waf_lab_rules.xml /var/ossec/etc/decoders/waf_lab_decoders.xml
sudo systemctl restart wazuh-manager
```
Run these on the manager host; if the manager is another machine, download the files from the dashboard instead. Test with `sudo /var/ossec/bin/wazuh-logtest` and paste a line from `events.jsonl`.

**C. No Wazuh yet?** Run the official single-node stack next to WAF Lab: https://github.com/wazuh/wazuh-docker (`single-node/`). It needs about 4 GB RAM and `sudo sysctl -w vm.max_map_count=262144`.

Rules 100200–100213 cover suspicious, would-block, blocked, honeypot, scanner tools, SQLi/XSS/traversal/command injection, rate limiting, response data leakage, jailed IPs and repeated attacks (with MITRE ATT&CK tags).

---

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `permission denied ... docker.sock` | Run `sudo usermod -aG docker $USER`, then log out and back in |
| `port is already allocated` | Change `WAF_PORT` in `.env` (e.g. 8081), then `docker compose up -d` |
| backend keeps restarting | `docker compose logs backend`. A missing `.env` value shows as `KeyError: 'JWT_SECRET'` etc. |
| `PermissionError: /var/log/waf-lab/events.jsonl` | Make `WAF_UID`/`WAF_GID` in `.env` match `id -u` / `id -g`, run `mkdir -p data/logs`, then `docker compose up -d` |
| mongo unhealthy / auth failed | You changed `MONGO_PASSWORD` after the first start. Mongo keeps the original. Restore the old value, or wipe with `docker compose down -v` |
| Login says "Invalid username or password" with the right password | `ADMIN_PASSWORD` is only used on first start. Reset with `reset_admin.py` (§6) |
| Login says "Too many failed attempts" | Wait 15 minutes, or run `reset_admin.py`, which also clears lockouts |
| Frontend build fails with a network error | Retry `docker compose build frontend`. If you're behind a proxy, configure Docker's proxy settings |
| Upstream "Private or internal addresses are refused" | By design (SSRF protection). Attached sites must have public addresses. Use the demo shop for local tests |
| Everything I send is blocked | You're in **Enforce** mode and your IP is jailed. Release it on Attackers, or switch to Detect |

---

## 10. Push your code to GitHub (from Emergent)

Saving to GitHub needs a paid Emergent plan (Standard or above).

1. Wait until the agent has finished, so the save doesn't contain half-written changes.
2. In the Emergent chat, click **+** → **Save to GitHub**. Some accounts see a **Save** button instead.
3. Click **Connect GitHub** if asked and approve Emergent. Allow pop-ups if your browser blocks them.
4. Pick **New repo** (enter a name, then **Create and link repo**; it'll be private, on `main`) or an existing repo you can write to.
5. Choose a branch, or type a new branch name, then click **Save**. Later pushes use **Save again**.
6. If GitHub has newer commits, choose **Save to a new branch** (safe) rather than Force push.

`.env` files, `node_modules` and database data are never pushed. Your local `.env` comes from `scripts/init-env.sh` (§3).

To keep working locally afterwards: run `git pull` on your machine, then `docker compose up -d --build`.

---

## 11. Security notes for this lab

- **Login:** a single owner with a bcrypt-hashed password (cost 12). The session is a signed JWT in an **httpOnly, SameSite=Strict** cookie scoped to `/api`, valid for 12 hours. Changing the password signs out all other sessions. Five failed logins lock that username from that IP for 15 minutes. State-changing calls also need a custom CSRF header.
- **Client IP:** `X-Forwarded-For` is only believed when it comes from the nginx container (`TRUSTED_PROXIES=172.28.0.20/32`), and then only its right-most untrusted hop. Forged headers from clients are ignored.
- **Upstreams:** DNS is resolved once, every address must be public, and the WAF connects to exactly that address (with TLS still verified against the hostname). This blocks SSRF and DNS rebinding.
- **Cookies of attached sites** are re-scoped to `/api/s/<site>/`, so sites can't read each other's cookies. The dashboard cookie is never forwarded upstream.
- **Proxied pages** run in a sandboxed origin, so XSS on a victim site can't touch the dashboard.
- **Containers:** the backend runs non-root, with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. Mongo is on an internal network with no port published.
- **Not covered:** the dashboard is plain HTTP (it only listens on localhost by default). If you ever expose it, put HTTPS in front of it (e.g. Caddy) and keep `WAF_BIND=127.0.0.1` behind that.
