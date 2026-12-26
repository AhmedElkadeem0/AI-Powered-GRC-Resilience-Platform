#!/bin/sh
# Starts the platform on http://127.0.0.1:8419 without Docker. ./run.sh setup only makes .env and installs the packages.
# In another terminal, ./run.sh samples sends it the sample Red and Blue messages.
set -e
cd "$(dirname "$0")"
[ -d .venv ] || { python3 -m venv .venv; .venv/bin/pip install -q -r requirements.txt; }
if [ ! -e .env ]; then
  new() { python3 -c "import secrets; print(secrets.token_urlsafe(32))"; }
  (umask 077; sed -e "s/^GRC_RED_TOKEN=.*/GRC_RED_TOKEN=$(new)/" -e "s/^GRC_BLUE_TOKEN=.*/GRC_BLUE_TOKEN=$(new)/" .env.example > .env)
  echo "Made .env with new tokens for Red and Blue."
fi
[ "$1" = setup ] && exit
set -a; . ./.env; set +a
[ "$1" = samples ] && { shift; exec .venv/bin/python -m grc.load_mock "$@"; }
exec .venv/bin/uvicorn grc.api:app --host 127.0.0.1 --port 8419
