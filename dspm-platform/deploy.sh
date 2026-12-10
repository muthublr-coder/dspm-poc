#!/usr/bin/env bash
# One-step deployment of the DSPM proof of concept on Ubuntu/Debian.
#   bash deploy.sh           install everything and initialise the database
#   bash deploy.sh --demo    also create fake sample files, scan them and print the report
# Safe to re-run. Works from whatever folder the repository was cloned or unzipped into.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
APP="$(pwd)"
DEMO=0; [ "${1:-}" = "--demo" ] && DEMO=1

SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
as_postgres() { if [ -n "$SUDO" ]; then sudo -u postgres "$@"; else runuser -u postgres -- "$@"; fi; }
start_service() {
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then $SUDO systemctl enable --now "$1"
  else $SUDO service "$1" start || true; fi
}

echo "== 1/6 System packages"
$SUDO apt-get update -y
$SUDO apt-get install -y python3 python3-venv python3-pip redis-server postgresql \
    tesseract-ocr poppler-utils openssl
start_service redis-server
start_service postgresql

echo "== 2/6 Settings (.env)"
if [ -f .env ]; then
  echo ".env exists, keeping it"
else
  RP=$(openssl rand -hex 16); PP=$(openssl rand -hex 16)
  as_postgres psql -c "CREATE USER dspm WITH PASSWORD '$PP';" || true
  as_postgres psql -c "CREATE DATABASE dspm OWNER dspm ENCODING 'UTF8' TEMPLATE template0;" || true
  CONF=/etc/redis/redis.conf
  $SUDO sed -i "s/^# *requirepass .*/requirepass $RP/;s/^appendonly no/appendonly yes/;s/^bind .*/bind 127.0.0.1 -::1/" $CONF
  $SUDO grep -q '^requirepass' $CONF || echo "requirepass $RP" | $SUDO tee -a $CONF >/dev/null
  $SUDO service redis-server restart 2>/dev/null || $SUDO systemctl restart redis-server
  cat > .env <<EOT
REDIS_URL=redis://:$RP@127.0.0.1:6379/0
DATABASE_URL=postgresql://dspm:$PP@127.0.0.1:5432/dspm
SPACY_MODEL=en_core_web_lg
BERT_MODEL=
DSPM_MCP_TOKEN=$(openssl rand -hex 24)
EOT
  chmod 600 .env
fi

echo "== 3/6 Python environment"
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q --upgrade pip
pip install -q -r requirements.txt

echo "== 4/6 Language model for name detection (spaCy en_core_web_lg, about 400 MB)"
MODEL=$(grep '^SPACY_MODEL=' .env | cut -d= -f2); MODEL=${MODEL:-en_core_web_lg}
python -c "import spacy; spacy.load('$MODEL')" 2>/dev/null || python -m spacy download "$MODEL"

echo "== 5/6 Folders and database"
mkdir -p "$HOME/SecurityData/Input" "$HOME/SecurityData/Output" "$HOME/SecurityData/Logs"
python -m dspm init-db
python -m dspm status

echo "== 6/6 Done"
if [ "$DEMO" = 1 ]; then
  echo "-- Demo: creating fake sample files"
  python tools/make_samples.py
  python -m dspm scan --force
  python -m dspm worker --drain
  python -m dspm.report
fi
cat <<MSG

Install complete in $APP
Next time, activate the environment first:   cd $APP && source .venv/bin/activate
Put files to check in: ~/SecurityData/Input     then run:  python -m dspm scan && python -m dspm worker --drain && python -m dspm.report
MSG
