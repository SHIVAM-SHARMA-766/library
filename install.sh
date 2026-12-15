#!/usr/bin/env bash
# Installs or updates Pahredar with Docker Compose.
#
#   curl -fsSL https://raw.githubusercontent.com/SHIVAM-SHARMA-766/pahredar/main/install.sh | bash
#
# or, from a clone, ./install.sh. Running it again updates the app and keeps
# your data and .env.
#
#   PAHREDAR_DIR   where to clone to (default ~/pahredar)
#   PORT           web UI port for a new install (default 3001)
set -euo pipefail

main() {
  local repo=https://github.com/SHIVAM-SHARMA-766/pahredar.git
  local dir=${PAHREDAR_DIR:-$HOME/pahredar}

  command -v docker >/dev/null || fail "Docker is not installed: https://docs.docker.com/get-docker/"
  docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is missing: https://docs.docker.com/compose/install/"
  docker info >/dev/null 2>&1 || fail "Docker is not running, or this user may not use it."

  # Run as a file inside a clone, use that clone. Piped into bash there is no
  # file ($0 is "bash"), so clone or update one; never use the current folder.
  local here
  here=$(dirname "$0")
  if [ -f "$0" ] && [ "$(basename "$0")" = install.sh ] && grep -qs '^name: pahredar-free$' "$here/docker-compose.yml"; then
    dir=$(cd "$here" && pwd)
  else
    command -v git >/dev/null || fail "git is not installed."
    if [ -d "$dir/.git" ]; then
      git -C "$dir" pull --ff-only
    else
      git clone --depth 1 "$repo" "$dir"
    fi
  fi
  cd "$dir"

  local created=
  if [ ! -f .env ]; then
    (
      umask 077
      sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(secret 32)/" \
        -e "s/^ADMIN_PASSWORD=.*/ADMIN_PASSWORD=$(secret 16)/" \
        -e "s/^PORT=.*/PORT=${PORT:-3001}/" .env.example > .env
    )
    created=1
  fi

  docker compose up -d --build --wait </dev/null

  echo
  echo "Pahredar is running: http://localhost:$(setting PORT)"
  if [ -n "$created" ]; then
    echo "  Email:    $(setting ADMIN_EMAIL)"
    echo "  Password: $(setting ADMIN_PASSWORD)"
    echo "  (both are saved in $dir/.env)"
    echo
    echo "The first data download is running in the background. Pages fill in"
    echo "when it finishes; see Data sync in the app."
  fi
}

fail() { echo "$*" >&2; exit 1; }

# secret prints n random hex characters.
secret() { od -An -N"$(($1 / 2))" -tx1 /dev/urandom | tr -d ' \n'; }

setting() { sed -n "s/^$1=//p" .env | tail -n 1; }

main "$@"
