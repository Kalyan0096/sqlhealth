# Collector (M4, M8, M9)

Read-only snapshot collector. It connects as a least-privilege login, runs only the queries listed in `manifest.py`, and writes them to a local SQLite repository. Nothing leaves the machine.

## Privacy guarantees (enforced in code, tested in every lab run)

| Guarantee | How |
|---|---|
| Never reads a row of user data | Login has no SELECT; explicit `DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE` on every user schema. Probe proves it on every object with `HAS_PERMS_BY_NAME` and a `SELECT TOP (0)` that must be denied. |
| Never runs with more privilege than needed | Privilege guard runs first in every session. It refuses to collect if the login is sysadmin, has CONTROL SERVER, or is in db_owner, db_datareader or db_datawriter. |
| Only the listed queries | `manifest.py` is the full list. Probe and report show each one's outcome. |
| No literal values from SQL text | `privacy.redact_sql` replaces strings (including `"double-quoted"`, a string under QUOTED_IDENTIFIER OFF), numbers, money and hex literals with `?` and drops comments before storing. An unterminated string, comment or identifier redacts everything after it. |
| No parameter values from plans | Plan XML is parsed in memory. Only its shape is stored (operators, objects, missing-index suggestions, warnings, parameter names). The raw XML is discarded. |
| No login or host names | Blocking capture keeps session ids and waits. Program names are reduced to a known client family (SSMS, SQLCMD, SqlClient...) or `app:<hash>`. Lock resources lose KEY hashes (derived from key values) and application lock names. |
| No values in error text | `privacy.redact_error` keeps the error number and wording; quoted parts and numbers become `?`. Applied where errors are written. |
| Every stored field is accounted for | `fields.py` classifies every column of every table; `python -m collector.scan repository.sqlite` checks each value against its class and fails on any unclassified column. The lab also runs canary queries and searches the raw database bytes for their values (M8). |
| Polite on the server | `LOCK_TIMEOUT 5000`, `DEADLOCK_PRIORITY LOW`, one connection, incremental Query Store reads. |

## Trust pack (M9)

| Evidence | Command | What it proves |
|---|---|---|
| Field manifest | `python -m collector.trustpack manifest` → `docs/field_manifest.md` | Every stored column and the kind of value it can hold; what is never stored. |
| Audit log | `python -m collector.audit verify repository.sqlite` | Hash chain over every collector run and snapshot: endpoint contacted, privilege guard result, every statement sent (matched by SHA-256 to `manifest.py`), rows written per table. |
| Egress self-test | `python -m collector.egress selftest` | Only the SQL Server driver imports network code; a socket guard (on in every collector run) refuses any other connection or name lookup before a packet is sent. |
| Kernel trace (Linux) | `python -m collector.egress trace --allow host:1433 -- <command>` | strace lists every connect/sendto of every thread, including the driver's C code: only the SQL Server endpoint appears. |
| Trust pack | `python -m collector.trustpack build repository.sqlite --probe ... --scan ... --egress ... --html ... --pdf ...` | One page of verdicts (least privilege, only listed statements, audit chain, no literals stored, no egress) with the evidence and the audit log's last hash. PDF needs `pip install reportlab`. |

## Statistics without reading tables (M3 design issue)

`sys.dm_db_stats_properties` needs SELECT on the table, which breaks the first guarantee. The collector uses `STATS_DATE()` + `sys.sysindexes.rowmodctr` + `sys.dm_db_partition_stats` instead, which need only metadata visibility (VIEW DEFINITION). `stats_props_probe` still runs as an expected failure so the report shows what a read-only login gets on each server version. A signed module stays the fallback if `rowmodctr` turns out to be unreliable.

## Permissions

`sql/00_collector_login.sql` grants the SQL 2022 fine-grained permissions (VIEW SERVER/DATABASE PERFORMANCE STATE) plus VIEW DEFINITION. It then impersonates the login and compares row counts with sysadmin for each view the collector needs. It widens to VIEW SERVER STATE or VIEW DATABASE STATE only for the scope that fell short, and prints which views needed it.

## Usage

For a pilot on a customer server, use the pilot kit instead: `pilot/README.md` (`python -m pilot check / collect / status / report`).

```bash
pip install -r collector/requirements.txt
export SHI_PASSWORD=...   # SHI_SERVER, SHI_PORT, SHI_USER, SHI_DATABASES optional
python -m collector.snapshot probe --report probe.txt
python -m collector.snapshot loop  --repo repository.sqlite --every 60 --stop-file /tmp/stop
python -m collector.report repository.sqlite
python -m pytest collector/tests -q          # offline tests, no SQL Server needed
```

## Repository layout

`snapshots`, `query_runs` (each query's status per snapshot) and `lab_fault_log` (lab ground truth only) are always present. Each manifest query gets its own table with `snapshot_id` (+ `database_name`).
- **Keyed (upsert):** `qs_intervals`, `qs_queries`, `qs_plans`, `qs_runtime_stats`, `qs_wait_stats`. One row per plan per interval, so M5 compares intervals rather than blended averages.
- **Per snapshot (append):** `wait_stats`, `indexes`, `partition_stats`, `missing_indexes`, `stats_meta`, `blocking`, `server_config`, `db_info`, `db_scoped_config`, `server_info`. Cumulative counters are diffed between snapshots in M5.

## M4 done when (from `results/<run_id>/`)
1. `01b_collector_login.txt`: every self-test row is `OK`. Note any `OK after widening`.
2. `06_collector_probe.txt` ends `RESULT: PASS`: all privilege flags 0, no object with data access, `SELECT TOP (0)` denied, every manifest query `ok`.
3. `07_collector_report.txt`: about 30 snapshots, 0 failed queries, and evidence for all four faults:
   f1 `FK_Sales_Orders_CustomerID` gone from the index list + a missing-index suggestion on `Sales.Orders`;
   f2 a second plan shape for `usp_GetOrdersByCustomer`;
   f3 `Lab.Events` stats `no_recompute = 1` with `modification_counter` ≥ 300,000;
   f4 blocking rows with `LCK_M_*` waits and a jump in Lock waits.
4. `repository.sqlite` is committed so M5 rules can be built locally against real data.
