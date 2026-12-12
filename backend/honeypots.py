"""Web honeypots: believable fake responses for decoy paths. All secrets are fake."""

FAKE_ENV = """APP_NAME=acme-supplies
APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:Zm9vYmFyLWhvbmV5cG90LWZha2Uta2V5LTEyMzQ1Ng==
DB_CONNECTION=mysql
DB_HOST=10.0.3.17
DB_PORT=3306
DB_DATABASE=acme_prod
DB_USERNAME=acme_admin
DB_PASSWORD=Spr1ng2024!acme
AWS_ACCESS_KEY_ID=AKIAHONEYPOT7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONEYPOTKEY
STRIPE_SECRET=sk_live_51HoneyPotFakeKeyDoNotUse000000
MAIL_PASSWORD=mailer-Acme#2024
"""

FAKE_GIT = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://deploy-bot:ghp_HoneyPotFakeToken0000000000000000@github.com/acme-supplies/storefront.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""

FAKE_SQL = """-- MySQL dump 10.13  Distrib 8.0.32, for Linux (x86_64)
-- Host: 10.0.3.17    Database: acme_prod
-- ------------------------------------------------------
DROP TABLE IF EXISTS `users`;
CREATE TABLE `users` (
  `id` int NOT NULL AUTO_INCREMENT,
  `email` varchar(191) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `role` varchar(32) DEFAULT 'customer',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
LOCK TABLES `users` WRITE;
INSERT INTO `users` VALUES (1,'admin@acme-supplies.test','$2y$10$HoneyPotHashHoneyPotHashHoneyPotHashHoneyPotHa','admin'),
(2,'j.miller@acme-supplies.test','$2y$10$FakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFa','staff'),
(3,'ops@acme-supplies.test','$2y$10$NotRealNotRealNotRealNotRealNotRealNotRealNotReal','staff');
UNLOCK TABLES;
DROP TABLE IF EXISTS `api_keys`;
INSERT INTO `api_keys` VALUES (1,'internal-billing','ak_live_HONEYPOT_9f8e7d6c5b4a'),(2,'warehouse-sync','ak_live_HONEYPOT_1a2b3c4d5e6f');
-- Dump completed on 2025-11-02  3:14:07
"""

FAKE_USERS = """{"data":[{"id":1,"email":"admin@acme-supplies.test","role":"admin","api_token":"tok_HONEYPOT_a81f","last_login":"2025-11-30T22:14:08Z"},{"id":2,"email":"j.miller@acme-supplies.test","role":"staff","api_token":"tok_HONEYPOT_c22e","last_login":"2025-11-29T09:02:51Z"},{"id":3,"email":"ops@acme-supplies.test","role":"staff","api_token":"tok_HONEYPOT_77b0","last_login":"2025-11-28T17:45:12Z"}],"total":3,"page":1}"""


def _login_page(title: str, action_label: str, failed: bool) -> str:
    err = '<p style="color:#b91c1c;margin:0 0 12px">Invalid username or password.</p>' if failed else ""
    return f"""<!doctype html><html><head><title>{title}</title><meta name="robots" content="noindex">
<style>body{{font-family:Arial,sans-serif;background:#f1f1f1;display:flex;justify-content:center;padding-top:80px}}
form{{background:#fff;padding:28px;width:320px;border:1px solid #ddd;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
input{{width:100%;padding:8px;margin:6px 0 14px;border:1px solid #ccc;box-sizing:border-box}}button{{background:#2271b1;color:#fff;border:0;padding:9px 16px;cursor:pointer}}</style></head>
<body><form method="post"><h2 style="margin-top:0">{title}</h2>{err}<label>Username</label><input name="log" autocomplete="username">
<label>Password</label><input name="pwd" type="password"><button type="submit">{action_label}</button></form></body></html>"""


def respond(decoy: str, method: str) -> tuple[int, str, str, float]:
    """Return (status, content_type, body, delay_seconds) for a decoy path."""
    d = decoy.lower().rstrip("/")
    post = method.upper() == "POST"
    if d == "/.env":
        return 200, "text/plain", FAKE_ENV, 0
    if d == "/.git/config":
        return 200, "text/plain", FAKE_GIT, 0
    if d.endswith(".sql"):
        return 200, "application/sql", FAKE_SQL, 0
    if d.startswith("/api"):
        return 200, "application/json", FAKE_USERS, 0
    if d == "/wp-login.php":
        return 200, "text/html", _login_page("WordPress › Log In", "Log In", post), 3.0 if post else 0
    if d == "/phpmyadmin":
        return 200, "text/html", _login_page("phpMyAdmin 5.2.1", "Go", post), 3.0 if post else 0
    if "admin" in d:
        return 200, "text/html", _login_page("Acme Supplies · Staff Admin", "Sign in", post), 3.0 if post else 0
    listing = "".join(f'<a href="#">{n}</a>\n' for n in ["../", "config.php.bak", "db_backup_2025-11.tar.gz", "credentials.txt", "users.csv"])
    return 200, "text/html", f"<html><head><title>Index of {decoy}</title></head><body><h1>Index of {decoy}</h1><pre>{listing}</pre></body></html>", 0
