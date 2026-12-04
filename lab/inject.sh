#!/usr/bin/env bash
# Inject a fault by name, or reset. Usage:
#   ./inject.sh f1_missing_index | f2_param_sniffing | f3_stale_stats | f4_blocking | reset_all
set -euo pipefail
F=sql/faults/$1.sql
[[ -f "$F" ]] || { echo "No such fault: $1"; ls sql/faults; exit 1; }
mkdir -p logs
if [[ "$1" == "f4_blocking" ]]; then
  nohup ./run_sql.sh "$F" > logs/f4_blocking.log 2>&1 &
  for v in 1 2 3; do
    nohup ./run_sql.sh sql/faults/f4_blocking_victim.sql > "logs/f4_blocking_victim_$v.log" 2>&1 &
  done
  nohup ./run_sql.sh sql/faults/f4_blocking_canary.sql > logs/f4_blocking_canary.log 2>&1 &
  echo "Blocking session started for 3 minutes, 3 victim sessions for 4, 1 canary victim (logs/f4_blocking*.log)"
else
  ./run_sql.sh "$F"
fi
