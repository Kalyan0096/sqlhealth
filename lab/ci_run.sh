#!/usr/bin/env bash
# Full M3 lab run, start to finish. Used by GitHub Actions; also works on a VM.
#   BASELINE_MINUTES=20 FAULT_MINUTES=10 ./ci_run.sh
set -uo pipefail
BASELINE=${BASELINE_MINUTES:-20}
FAULT=${FAULT_MINUTES:-10}
mkdir -p results logs
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }

step "1. SQL Server + WideWorldImporters"
./setup_vm.sh 2>&1 | tee results/00_setup.txt || exit 1

step "2. Configure, lab schema, fault log"
{ ./run_sql.sh sql/01_configure.sql && ./run_sql.sh sql/02_lab_schema.sql && ./run_sql.sh sql/03_fault_log.sql; } \
  2>&1 | tee results/01_schema.txt || exit 1

step "3. Workload for $((BASELINE + FAULT)) min (baseline $BASELINE, faults $FAULT)"
./workload.sh 4 $((BASELINE + FAULT))
sleep $((BASELINE * 60))

step "4. Check before faults"
./run_sql.sh sql/m3_check.sql > results/02_check_before_faults.txt 2>&1

step "5. Inject faults"
{ ./inject.sh f1_missing_index; ./inject.sh f2_param_sniffing; ./inject.sh f3_stale_stats; ./inject.sh f4_blocking; } \
  2>&1 | tee results/03_inject.txt

step "6. Let the workload run on the faulty lab"
sleep $((FAULT * 60))
# Workload sessions run in the background from workload.sh; wait up to 5 min for them to end.
for i in $(seq 1 30); do pgrep -f "usp_RunWorkload|f4_blocking" >/dev/null || break; sleep 10; done

step "7. Check after faults"
./run_sql.sh sql/m3_check.sql > results/04_check_after_faults.txt 2>&1
cat results/04_check_after_faults.txt
tail -n 3 logs/*.log > results/05_session_logs.txt 2>&1
echo "done"
