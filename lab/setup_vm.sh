#!/usr/bin/env bash
# M3 step 1: run ON the cloud VM (Ubuntu 22.04/24.04, x86_64, 2+ vCPU, 8 GB RAM, 40 GB disk).
# Installs Docker, starts SQL Server 2022 Developer bound to localhost only,
# downloads and restores WideWorldImporters.
set -euo pipefail

CONTAINER=sqllab
IMAGE=mcr.microsoft.com/mssql/server:2022-latest
ENV_FILE="$HOME/.sqllab.env"
WWI_URL="https://github.com/Microsoft/sql-server-samples/releases/download/wide-world-importers-v1.0/WideWorldImporters-Full.bak"

[[ "$(uname -m)" == "x86_64" ]] || { echo "Needs an x86_64 VM (SQL Server has no ARM build)"; exit 1; }

# 1. Docker
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
  echo ">> Docker installed. Log out, log back in, then re-run this script."; exit 0
fi

# 2. SA password (generated once, stored only on the VM)
if [[ ! -f "$ENV_FILE" ]]; then
  PW="Lab$(openssl rand -hex 12)!a"
  printf 'MSSQL_SA_PASSWORD=%s\n' "$PW" > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
fi
# shellcheck disable=SC1090
source "$ENV_FILE"

# 3. Container. The port is bound to 127.0.0.1 only; reach it from the Mac through an SSH tunnel.
if ! docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  docker volume create sqllab_data >/dev/null
  docker run -d --name "$CONTAINER" \
    -e ACCEPT_EULA=Y -e MSSQL_PID=Developer \
    -e MSSQL_SA_PASSWORD="$MSSQL_SA_PASSWORD" \
    -p 127.0.0.1:1433:1433 \
    -v sqllab_data:/var/opt/mssql \
    --memory 6g --restart unless-stopped \
    "$IMAGE"
fi
docker start "$CONTAINER" >/dev/null

SQLCMD=(docker exec -i "$CONTAINER" /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C -b)
echo ">> Waiting for SQL Server..."
for i in $(seq 1 60); do "${SQLCMD[@]}" -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 2; done
"${SQLCMD[@]}" -Q "SELECT @@VERSION" -h -1

# 4. WideWorldImporters
if ! "${SQLCMD[@]}" -h -1 -Q "SET NOCOUNT ON; SELECT DB_ID('WideWorldImporters')" | grep -q '[0-9]'; then
  docker exec "$CONTAINER" mkdir -p /var/opt/mssql/backup
  if ! docker exec "$CONTAINER" test -f /var/opt/mssql/backup/wwi.bak; then
    curl -fL "$WWI_URL" -o /tmp/wwi.bak
    docker cp /tmp/wwi.bak "$CONTAINER":/var/opt/mssql/backup/wwi.bak
    rm -f /tmp/wwi.bak
  fi
  "${SQLCMD[@]}" -Q "
RESTORE DATABASE WideWorldImporters FROM DISK = '/var/opt/mssql/backup/wwi.bak'
WITH MOVE 'WWI_Primary'          TO '/var/opt/mssql/data/WideWorldImporters.mdf',
     MOVE 'WWI_UserData'         TO '/var/opt/mssql/data/WideWorldImporters_UserData.ndf',
     MOVE 'WWI_Log'              TO '/var/opt/mssql/data/WideWorldImporters.ldf',
     MOVE 'WWI_InMemory_Data_1'  TO '/var/opt/mssql/data/WideWorldImporters_InMemory_Data_1',
     STATS = 10;"
fi

echo ">> Done. Next: ./run_sql.sh sql/01_configure.sql"
