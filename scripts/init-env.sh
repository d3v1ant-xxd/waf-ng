#!/usr/bin/env bash
# Generates ./.env with random secrets for the Docker setup. Refuses to overwrite an existing one.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f .env ]; then
  echo ".env already exists. Delete it first if you really want new secrets." >&2
  exit 1
fi

rand() { openssl rand -hex "$1"; }
PASS="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"

cat > .env <<EOF
ADMIN_USERNAME=admin
ADMIN_PASSWORD=${PASS}
JWT_SECRET=$(rand 32)
ORIGIN_SECRET=$(rand 24)
MONGO_USER=waf
MONGO_PASSWORD=$(rand 16)
WAF_UID=$(id -u)
WAF_GID=$(id -g)
WAF_BIND=127.0.0.1
WAF_PORT=8080
EOF
chmod 600 .env
mkdir -p data/logs

echo "Created .env"
echo "  Dashboard login -> username: admin   password: ${PASS}"
echo "  (stored in .env; change it later from the key icon in the dashboard)"
