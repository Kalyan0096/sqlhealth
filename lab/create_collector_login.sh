#!/usr/bin/env bash
# M4: create (or re-key) the least-privilege collector login, shi_collector.
# Its password is generated once and kept only in ~/.sqllab.env (never in the repo).
set -euo pipefail
ENV_FILE="$HOME/.sqllab.env"
source "$ENV_FILE"
if [[ -z "${COLLECTOR_PASSWORD:-}" ]]; then
  COLLECTOR_PASSWORD="Col$(openssl rand -hex 12)!a"
  printf 'COLLECTOR_PASSWORD=%s\n' "$COLLECTOR_PASSWORD" >> "$ENV_FILE"
fi
docker exec -i sqllab /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C -b -W \
  -v CollectorPassword="$COLLECTOR_PASSWORD" CollectorDb="${COLLECTOR_DB:-WideWorldImporters}" \
  < ../collector/sql/00_collector_login.sql
