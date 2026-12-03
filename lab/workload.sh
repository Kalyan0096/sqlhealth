#!/usr/bin/env bash
# Run N parallel workload sessions for M minutes in the background. Usage:
#   ./workload.sh 4 60     # 4 sessions, 60 minutes
set -euo pipefail
SESSIONS=${1:-4}; MINUTES=${2:-30}
mkdir -p logs
for i in $(seq 1 "$SESSIONS"); do
  nohup ./run_sql.sh -Q "EXEC Lab.usp_RunWorkload @Minutes = $MINUTES" > "logs/workload_$i.log" 2>&1 &
done
echo "Started $SESSIONS sessions for $MINUTES min. Logs in lab/logs/"
