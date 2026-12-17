#!/usr/bin/env bash
# Updates this install, or runs your own changes to test them.
#
#   ./update.sh              get the latest version and run it
#   ./update.sh --local      run the code in this folder as it is now, with
#                            changes you have not committed; downloads nothing
#   ./update.sh --rollback   go back to the version that ran before
#
# Your data and .env are kept. If the new version does not start, the one that
# ran before is started again. A rollback changes the program, not the data.
set -euo pipefail

main() {
  cd "$(dirname "$0")"
  local mode=${1:-}
  case "$mode" in
    ''|--local|--rollback) ;;
    -h|--help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) fail "Unknown option $mode. Use --local, --rollback, or nothing." ;;
  esac
  docker info >/dev/null 2>&1 || fail "Docker is not running, or this user may not use it."
  [ -f .env ] || fail "Nothing is installed here yet. Run ./install.sh first."
  project=$(docker compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
  [ -n "$project" ] || fail "docker-compose.yml or .env has an error; run: docker compose config"

  if [ "$mode" = --rollback ]; then
    has_previous || fail "There is no earlier version to go back to."
    restore || fail "The earlier version did not start. See: docker compose logs backend"
    echo "Back on the earlier version: $(running)"
    exit 0
  fi

  if [ "$mode" != --local ]; then
    command -v git >/dev/null || fail "git is not installed."
    local from to
    from=$(git rev-parse HEAD)
    git pull --ff-only --quiet || fail "Could not get the latest version (see above). Nothing was changed. To run the code in this folder instead: ./update.sh --local"
    to=$(git rev-parse HEAD)
    if [ "$from" != "$to" ]; then
      echo "New since your version:"
      git log --format='  - %s' "$from..$to" | head -n 20
      echo
    elif [ "$(running)" = "$(./install.sh --version)" ] && healthy; then
      echo "Already up to date: $(running)"
      exit 0
    fi
  fi

  local before kept=
  before=$(running)
  if healthy; then keep && kept=1; fi
  if ./install.sh; then
    echo
    echo "Updated: ${before:-unknown version} -> $(running)"
    [ -z "$kept" ] || echo "To go back: ./update.sh --rollback"
    exit 0
  fi
  echo >&2
  if [ -z "$kept" ]; then fail "The update did not start. See the messages above, and: docker compose logs backend"; fi
  echo "The update did not start, so the earlier version is being started again." >&2
  docker compose logs --no-log-prefix --tail 15 backend >&2 || true
  restore || fail "The earlier version did not start either. See: docker compose logs backend"
  fail "Still on the earlier version: $(running). Your data is unchanged."
}

# The version label of the backend that is running now, or nothing.
running() {
  local id
  id=$(docker compose ps -q backend 2>/dev/null) || true
  [ -z "$id" ] || docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$id"
}

healthy() {
  local s id
  for s in backend frontend; do
    id=$(docker compose ps -q "$s" 2>/dev/null)
    [ -n "$id" ] && [ "$(docker inspect -f '{{.State.Health.Status}}' "$id")" = healthy ] || return 1
  done
}

# keep remembers the running images as "previous".
keep() {
  local s
  for s in backend frontend; do
    docker tag "$(docker inspect -f '{{.Image}}' "$(docker compose ps -q "$s")")" "$project-$s:previous"
  done
}

has_previous() {
  docker image inspect "$project-backend:previous" "$project-frontend:previous" >/dev/null 2>&1
}

# restore starts the "previous" images without building.
restore() {
  local s
  for s in backend frontend; do docker tag "$project-$s:previous" "$project-$s:latest"; done
  docker compose up -d --no-build --wait </dev/null
}

fail() { echo "$*" >&2; exit 1; }

main "$@"
