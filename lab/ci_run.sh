#!/usr/bin/env bash
# Full lab run (M3 lab + M4 collector + M5 rules + M8 privacy scan + M9 trust pack + pilot kit), start to finish. Used by GitHub Actions; also works on a VM.
#   BASELINE_MINUTES=20 FAULT_MINUTES=10 ./ci_run.sh
set -uo pipefail
BASELINE=${BASELINE_MINUTES:-20}
FAULT=${FAULT_MINUTES:-10}
PY=${PYTHON:-python3}
REPO_DB="$PWD/results/repository.sqlite"
STOP_FILE=/tmp/shi_collector_stop
mkdir -p results logs
rm -f "$STOP_FILE"
step() { echo; echo "=== $(date -u +%H:%M:%S) $*"; }
# M9: run a command under strace (every connect/sendto of every thread) when available.
traced() { local log=$1; shift
  if command -v strace >/dev/null; then strace -f -qq -s 1 -e trace=connect,sendto,sendmsg -o "$log" "$@"; else "$@"; fi; }
ALLOW="127.0.0.1:1433"

step "1. SQL Server + WideWorldImporters"
./setup_vm.sh 2>&1 | tee results/00_setup.txt || exit 1

step "2. Configure, lab schema, fault log"
{ ./run_sql.sh sql/01_configure.sql && ./run_sql.sh sql/02_lab_schema.sql && ./run_sql.sh sql/03_fault_log.sql; } \
  2>&1 | tee results/01_schema.txt || exit 1

step "2b. M4: read-only collector login + permission probe"
./create_collector_login.sh 2>&1 | tee results/01b_collector_login.txt || exit 1
source "$HOME/.sqllab.env"
export SHI_SERVER=127.0.0.1 SHI_PORT=1433 SHI_USER=shi_collector SHI_PASSWORD="$COLLECTOR_PASSWORD" \
       SHI_DATABASES=WideWorldImporters SHI_SLOW_EVERY_MIN=5   # lab: fragmentation every 5 min, not 15
(cd .. && $PY -m collector.snapshot probe --report lab/results/06_collector_probe.txt) || echo "!! collector probe reported problems"

step "3. Workload for $((BASELINE + FAULT)) min (baseline $BASELINE, faults $FAULT) + collector every 60 s"
./workload.sh 4 $((BASELINE + FAULT))
# Fail fast if the workload died at start (a broken lab would waste the whole 35-min run).
sleep 30
if grep -l "^Msg " logs/workload_*.log; then
  echo "!! workload sessions failed at start:"; tail -n 5 logs/workload_*.log; exit 1
fi
(cd .. && traced lab/logs/collector.strace $PY -m collector.snapshot loop --repo "$REPO_DB" --label lab --every 60 \
   --max-minutes $((BASELINE + FAULT + 20)) --stop-file "$STOP_FILE") > logs/collector.log 2>&1 &
COLLECTOR_PID=$!
# M8: canary statements (literals in every form) during the baseline; the privacy scan in
# step 10 proves none of their values reached the repository.
sleep 120
./run_sql.sh sql/canary_queries.sql > logs/canary_queries.log 2>&1 || echo "!! canary queries failed (see logs/canary_queries.log)"
sleep $((BASELINE * 60 - 120))

step "4. Check before faults"
./run_sql.sh sql/m3_check.sql > results/02_check_before_faults.txt 2>&1

step "5. Inject faults"
# f9 first: RECONFIGURE of max server memory flushes the whole plan cache, which would throw
# away f2's sniffed plan seconds after it was compiled (run 47287086613).
{ for f in f9_config_change f1_missing_index f2_param_sniffing f3_stale_stats f4_blocking f5_implicit_conversion \
           f6_spill f7_index_hygiene f8_fragmentation f10_deploy; do ./inject.sh "$f"; done; } \
  2>&1 | tee results/03_inject.txt

step "6. Let the workload run on the faulty lab"
sleep $((FAULT * 60))
# Workload sessions run in the background from workload.sh; wait up to 5 min for them to end.
for i in $(seq 1 30); do pgrep -f "usp_RunWorkload|f4_blocking" >/dev/null || break; sleep 10; done

step "7. Check after faults"
./run_sql.sh sql/m3_check.sql > results/04_check_after_faults.txt 2>&1
cat results/04_check_after_faults.txt
tail -n 3 logs/workload_*.log logs/f4_blocking*.log logs/canary_queries.log > results/05_session_logs.txt 2>&1

step "8. M4: final snapshot, ground truth, collector report"
sleep 60                       # let one more snapshot pick up the last Query Store flush
touch "$STOP_FILE"; wait "$COLLECTOR_PID"
(cd .. && traced lab/logs/final.strace $PY -m collector.snapshot once --repo "$REPO_DB" --label final) >> logs/collector.log 2>&1
docker exec -i sqllab /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C \
  -d WideWorldImporters -h -1 -W -s '|' \
  -Q "SET NOCOUNT ON; SELECT fault, action, CONVERT(varchar(19), at_utc, 120) FROM Lab.FaultLog ORDER BY id" \
  > logs/faultlog.txt 2>&1
(cd .. && $PY -m collector.snapshot import-faults --repo "$REPO_DB" --file lab/logs/faultlog.txt)
(cd .. && $PY -m collector.report "$REPO_DB") > results/07_collector_report.txt 2>&1
cat results/07_collector_report.txt
cp logs/collector.log results/08_collector_log.txt
step "9. M5: rules engine findings + Gate 2 score"
(cd .. && $PY -m analyzer "$REPO_DB" --json lab/results/findings.json --html lab/results/report.html) > results/09_findings.txt 2>&1
(cd .. && $PY -m analyzer.score "$REPO_DB") > results/10_gate2_score.txt 2>&1 || echo "!! Gate 2 did not pass"
cat results/10_gate2_score.txt
step "10. M8: privacy scan (field check + canaries in the raw bytes)"
(cd .. && $PY -m collector.scan "$REPO_DB" --canaries lab/canaries.txt \
   --extra lab/results/findings.json lab/results/09_findings.txt lab/results/07_collector_report.txt \
           lab/logs/collector.log) > results/11_privacy_scan.txt 2>&1 || echo "!! privacy scan FAILED"
cat results/11_privacy_scan.txt
step "11. M9: egress self-test, kernel traces, audit log, trust pack"
(cd .. && $PY -m collector.egress selftest --report lab/results/12_egress.txt) || echo "!! egress self-test FAILED"
{ echo; echo "--- 3. Kernel trace (strace: every connect/sendto/sendmsg of every thread, incl. the driver's C code)"; } >> results/12_egress.txt
if command -v strace >/dev/null; then
  (cd .. && $PY -m collector.egress summarize lab/logs/collector.strace --allow "$ALLOW" --report lab/results/12_egress.txt \
     --title "collector loop, whole run ($((BASELINE + FAULT)) min)")
  (cd .. && $PY -m collector.egress summarize lab/logs/final.strace --allow "$ALLOW" --report lab/results/12_egress.txt \
     --title "collector final snapshot")
  (cd .. && $PY -m collector.egress trace --allow "$ALLOW" --report lab/results/12_egress.txt --log lab/logs/analyzer.strace \
     -- $PY -m analyzer "$REPO_DB" --html /tmp/report_traced.html) > /dev/null
  (cd .. && $PY -m collector.egress trace --allow "$ALLOW" --report lab/results/12_egress.txt --log lab/logs/trustpack.strace \
     -- $PY -m collector.trustpack build "$REPO_DB" --probe lab/results/06_collector_probe.txt \
        --scan lab/results/11_privacy_scan.txt --egress lab/results/12_egress.txt) > /dev/null
else
  echo "  strace not installed: kernel trace skipped" >> results/12_egress.txt
fi
cat results/12_egress.txt
(cd .. && $PY -m collector.audit verify "$REPO_DB") > results/13_audit.txt 2>&1 || echo "!! audit verify FAILED"
cat results/13_audit.txt
(cd .. && $PY -m collector.trustpack build "$REPO_DB" --probe lab/results/06_collector_probe.txt \
   --scan lab/results/11_privacy_scan.txt --egress lab/results/12_egress.txt \
   --html lab/results/trust_pack.html --pdf lab/results/trust_pack.pdf) > results/14_trust_pack.txt 2>&1 || echo "!! trust pack FAILED"
cat results/14_trust_pack.txt
step "12. Pilot kit against the live lab: pre-check, check, collect, status, report, login removal"
# Last step: it removes the collector login. Env settings above override pilot.env; SHI_META_EVERY_MIN=5
# comes from pilot.env, so this also exercises metadata every 5 minutes on a live server.
PILOT_DIR="$PWD/pilot_data"; rm -rf "$PILOT_DIR"; mkdir -p "$PILOT_DIR"
cp ../pilot/pilot.env.example "$PILOT_DIR/pilot.env"
pilot() { (cd .. && SHI_PILOT_DIR="$PILOT_DIR" $PY -m pilot "$@"); }
{
  echo "--- pilot/sql/precheck.sql"; ./run_sql.sh ../pilot/sql/precheck.sql || echo "!! precheck FAILED"
  echo; echo "--- python -m pilot check"; pilot check || echo "!! pilot check FAILED"
  echo; echo "--- python -m pilot collect --minutes 6 (metadata every 5 min)"; pilot collect --minutes 6 | tail -8
  echo; echo "--- python -m pilot status"; pilot status || echo "!! pilot status FAILED"
  echo; echo "--- metadata collections per query (6 snapshots expected, indexes etc. 2)"
  $PY - "$PILOT_DIR/repository.sqlite" <<'PYEOF'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
n = db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
print(f"  snapshots {n}")
for q, c in db.execute("SELECT query_name, COUNT(DISTINCT snapshot_id) FROM query_runs WHERE status = 'ok' "
                       "AND query_name IN ('indexes','stats_meta','objects','partition_stats','wait_stats') GROUP BY 1"):
    print(f"  {q:<16} collected in {c} snapshots")
PYEOF
  echo; echo "--- python -m pilot report --all"; pilot report --all | tail -14
  echo; echo "--- pilot/sql/remove_login.sql"; ./run_sql.sh ../pilot/sql/remove_login.sql || echo "!! remove_login FAILED"
  echo; echo "--- python -m pilot check after removal (must not log in)"
  if pilot check > /dev/null 2>&1; then echo "!! pilot check still PASSES after removal"; else echo "  check fails after removal, as expected"; fi
} > results/17_pilot_kit.txt 2>&1
cat results/17_pilot_kit.txt
ls -la "$REPO_DB"
echo "done"
