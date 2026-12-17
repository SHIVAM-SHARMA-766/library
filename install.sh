#!/usr/bin/env bash
# Installs or updates Library with Docker Compose.
#
#   curl -fsSL https://raw.githubusercontent.com/SHIVAM-SHARMA-766/library/main/install.sh | bash
#
# or, from a clone, ./install.sh. Running it again updates the app and keeps
# your data and .env.
#
#   LIBRARY_DIR   where to clone to (default ~/library, or ~/pahredar if you
#                 installed under the earlier name)
#   PORT          web UI port for a new install (default 3010)
set -euo pipefail

main() {
  if [ "${1:-}" = --version ]; then cd "$(dirname "$0")"; version; exit 0; fi
  local repo=https://github.com/SHIVAM-SHARMA-766/library.git
  local dir=${LIBRARY_DIR:-${PAHREDAR_DIR:-$HOME/library}}
  # The app was called Pahredar before. Keep using that clone: its .env holds
  # the password of the existing database.
  if [ -z "${LIBRARY_DIR:-}${PAHREDAR_DIR:-}" ] && [ ! -d "$dir/.git" ] && [ -f "$HOME/pahredar/.env" ]; then
    dir=$HOME/pahredar
  fi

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
        -e "s/^PORT=.*/PORT=${PORT:-3010}/" .env.example > .env
    )
    created=1
  fi

  APP_VERSION=$(version) docker compose up -d --build --wait </dev/null

  echo
  echo "Library is running: http://localhost:$(setting PORT)"
  if [ -n "$created" ]; then
    echo "The first data download is running in the background. Pages fill in"
    echo "when it finishes; see Data sync in the app."
  fi
}

fail() { echo "$*" >&2; exit 1; }

# version names the code being built: the last commit's date and ID, plus
# "local" when the folder holds changes that are not committed.
version() {
  local v
  v=$(git log -1 --format='%cs %h' 2>/dev/null) || { echo unknown; return; }
  [ -z "$(git status --porcelain -- backend frontend docker-compose.yml)" ] || v="$v local"
  echo "$v"
}

# secret prints n random hex characters.
secret() { od -An -N"$(($1 / 2))" -tx1 /dev/urandom | tr -d ' \n'; }

setting() { sed -n "s/^$1=//p" .env | tail -n 1; }

main "$@"
