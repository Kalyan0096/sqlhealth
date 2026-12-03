#!/usr/bin/env bash
# Run a .sql file (or -Q "query") against the lab as sa. Usage:
#   ./run_sql.sh sql/01_configure.sql
#   ./run_sql.sh -Q "SELECT 1"
set -euo pipefail
source "$HOME/.sqllab.env"
SQLCMD=(docker exec -i sqllab /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C -b -d WideWorldImporters -W)
if [[ "${1:-}" == "-Q" ]]; then "${SQLCMD[@]}" -Q "$2" < /dev/null; else "${SQLCMD[@]}" < "$1"; fi
