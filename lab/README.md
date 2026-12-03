# M3: Test lab

## Free option: GitHub Actions (no VM needed)
Push this repo to GitHub, then go to **Actions → Lab run (M3 lab + M4 collector) → Run workflow**. The run takes about 35 minutes. It starts SQL Server, creates the read-only `shi_collector` login, builds the baseline while the collector snapshots every 60 s, injects the faults and runs the checks. Results, including the collector's `repository.sqlite`, are committed to `results/<run_id>/` and shown on the run's summary page. `ci_run.sh` is the script it runs. See `collector/README.md` for the M4 "done when" list.

The VM steps below are only needed if you want a lab that stays up between runs.

SQL Server 2022 Developer in Docker on a cloud Linux VM. WideWorldImporters plus synthetic `Lab.*` tables, a workload generator and 4 fault scripts (10 by Gate 2).

## 1. Create the VM
- Any cloud provider. **x86_64**, Ubuntu 22.04 or 24.04, **2 vCPU / 8 GB RAM / 40 GB disk**. Mumbai or Hyderabad region for low latency.
- Firewall: allow **SSH (22) only, from your IP**. Never open 1433.
- Stop the VM when you're not using it to save cost. The Docker volume keeps the data.

## 2. Copy the lab and set it up (from your Mac)
```bash
scp -r lab youruser@VM_IP:~/
ssh youruser@VM_IP
cd ~/lab && chmod +x *.sh
./setup_vm.sh            # first run installs Docker -> log out/in -> run again
./run_sql.sh sql/01_configure.sql
./run_sql.sh sql/02_lab_schema.sql      # ~1-2 min
./run_sql.sh sql/03_fault_log.sql
```

## 3. Build a baseline, then inject faults
```bash
./workload.sh 4 40       # 4 sessions, 40 min. Leave it running healthy.
# after ~30 min:
./inject.sh f1_missing_index
./inject.sh f2_param_sniffing
./inject.sh f3_stale_stats
./inject.sh f4_blocking
# wait 10 min for the workload to run on the faulty state
./run_sql.sh sql/m3_check.sql
./inject.sh reset_all
```

## 4. Reach it from the Mac (needed for M4)
```bash
ssh -N -L 1433:localhost:1433 youruser@VM_IP
# then connect to localhost,1433 from Azure Data Studio / VS Code mssql / pyodbc
```

## M3 done when
1. `m3_check.sql` shows compat 150, Query Store READ_WRITE, 1M + 200k lab rows.
2. All 4 `Lab.*` procs appear in Query Store with executions above 0, and 6 or more intervals exist.
3. After the faults, `usp_GetOrdersByCustomer` and `usp_SalesOrdersByCustomer` show **2+ plans** and higher avg_reads, and FaultLog has 4 inject rows.

| Fault | Rule(s) it must trigger |
|---|---|
| f1_missing_index | 4 Missing index, 1 Plan regression |
| f2_param_sniffing | 2 Parameter sniffing, 1 Plan regression |
| f3_stale_stats | 3 Stale statistics |
| f4_blocking | 6 Blocking, 9 Wait-stat shift |

Faults 5-10 (implicit conversion, spill, unused/duplicate index, fragmentation, config change, deploy/DDL) get added in Phase 2.
