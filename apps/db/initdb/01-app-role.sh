#!/usr/bin/env bash
# Runs once, on first start with an empty data directory.
# Creates the schema and a least-privilege role for the API:
#   - the API never connects as the owner/superuser,
#   - app_rw can only SELECT and INSERT on notes (no UPDATE, DELETE, DDL).
# The app password is read from a mounted secret file, never from an env var.
set -Eeuo pipefail

APP_DB_USER="${APP_DB_USER:-app_rw}"
APP_DB_PASSWORD_FILE="${APP_DB_PASSWORD_FILE:-/run/secrets/app_db_password}"

if [[ ! "$APP_DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
  echo "invalid APP_DB_USER" >&2; exit 1
fi
if [[ ! "$APP_DB_PASSWORD_FILE" =~ ^/[A-Za-z0-9_./-]+$ ]] || [[ ! -s "$APP_DB_PASSWORD_FILE" ]]; then
  echo "APP_DB_PASSWORD_FILE missing or invalid" >&2; exit 1
fi

# psql reads the password itself via \set + backticks, so it never shows up in argv.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=app_user="$APP_DB_USER" --set=db_name="$POSTGRES_DB" <<EOSQL
\set app_pw \`cat ${APP_DB_PASSWORD_FILE}\`

REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE TABLE IF NOT EXISTS public.notes (
  id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  title      varchar(120) NOT NULL CHECK (length(btrim(title)) > 0),
  body       varchar(2000) NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notes_created_at_idx ON public.notes (created_at DESC);

CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pw'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 30;

GRANT CONNECT ON DATABASE :"db_name" TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT, INSERT ON public.notes TO :"app_user";
EOSQL
