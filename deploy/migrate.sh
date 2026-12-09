#!/usr/bin/env bash
# Minimal migration runner: applies deploy/migrations/NNNN_*.sql in order, each in a
# single transaction, recording applied files in schema_migrations. Runs psql inside
# the compose postgres container, so no DB driver or migration tool is needed.
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE=(docker compose -f deploy/docker-compose.yml)
PGUSER="${UG_PG_USER:-uploadguard}"
PGDB="${UG_PG_DB:-uploadguard}"
psql() { "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -q -U "$PGUSER" -d "$PGDB" "$@"; }

psql -c "SET client_min_messages TO warning; CREATE TABLE IF NOT EXISTS schema_migrations (
  name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());"

for f in deploy/migrations/[0-9][0-9][0-9][0-9]_*.sql; do
  name="$(basename "$f")"
  if [[ ! "$name" =~ ^[0-9]{4}_[a-z0-9_]+\.sql$ ]]; then
    echo "invalid migration name: $name" >&2; exit 1
  fi
  done_already="$(psql -tA -c "SELECT 1 FROM schema_migrations WHERE name = '$name'")"
  if [[ "$done_already" == "1" ]]; then
    echo "skip   $name"; continue
  fi
  { echo "BEGIN;"; cat "$f"; echo "INSERT INTO schema_migrations(name) VALUES ('$name');"; echo "COMMIT;"; } | psql
  echo "apply  $name"
done
