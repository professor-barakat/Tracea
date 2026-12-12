#!/bin/sh
# Creates the runtime role used by the API and workers. It is subject to row-level security.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tracea_app') THEN
    CREATE ROLE tracea_app LOGIN PASSWORD '${APP_DB_PASSWORD}' NOBYPASSRLS;
  END IF;
END \$\$;
SQL
