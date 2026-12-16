#!/usr/bin/env bash
# Generates local secrets in ./secrets (gitignored). Existing files are kept.
# The folder is 0700 so only you can enter it; files are 0644 so the non-root
# users inside the containers (uid 65532 and 10070) can read the bind mounts.
set -Eeuo pipefail
cd "$(dirname "$0")/.."

umask 077
mkdir -p secrets
chmod 700 secrets

gen() {
  local f="secrets/$1.txt"
  if [[ -s "$f" ]]; then
    echo "keep   $f"
  else
    openssl rand -hex "$2" > "$f"
    echo "create $f"
  fi
  chmod 644 "$f"
}

gen api_token 32           # 64 hex chars
gen db_owner_password 24
gen app_db_password 24
