#!/bin/sh
# Builds the images and writes .env, with new random keys, for docker-compose.yml. A value
# that is already there stays as it is, so it does no harm to run this again.
set -eu
cd "$(dirname "$0")"
umask 077
touch .env
chmod 600 .env

have() { grep -q "^$1=." .env; }
put() {
  { grep -v "^$1=" .env || true; printf '%s=%s\n' "$1" "$2"; } >.env.new
  mv .env.new .env
}
password() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

have ZTG_MASTER_KEY || put ZTG_MASTER_KEY "$(head -c 32 /dev/urandom | base64)"
for name in ZTG_POSTGRES_PASSWORD ZTG_DATABASE_PASSWORD ZTG_REDIS_PASSWORD; do
  have "$name" || put "$name" "$(password)"
done

if ! have ZTG_SECRET_STRIPE && [ -t 0 ]; then
  printf 'Paste the secret key of a Stripe sandbox (it stays hidden), or press Enter to add it later: '
  trap 'stty echo' EXIT
  trap 'exit 1' INT TERM
  stty -echo
  read -r key
  stty echo
  echo
  case $key in
    "") ;;
    *_live_*) echo "That is a live key, which moves real money, so it was not saved. Run this again with a key from a sandbox." >&2; exit 1 ;;
    *) put ZTG_SECRET_STRIPE "$key" ;;
  esac
fi

# The compose file refuses to start without ZTG_RUNTIME_KEYS, which only the new image can work
# out. This is not `docker compose run`, because that replaces a ztg-control that is running.
ZTG_RUNTIME_KEYS=unknown docker compose build
image=$(docker build -q -f ../docker/Dockerfile.control ../..)
ZTG_MASTER_KEY=$(sed -n 's/^ZTG_MASTER_KEY=//p' .env)
export ZTG_MASTER_KEY
keys=$(docker run --rm --network none -e ZTG_MASTER_KEY --entrypoint /ztg-ctl "$image" public-keys)
put ZTG_RUNTIME_KEYS "${keys#ZTG_RUNTIME_KEYS=}"

echo "Ready. The settings are in $(pwd)/.env: keep that file safe. Now run: docker compose up -d --wait"
