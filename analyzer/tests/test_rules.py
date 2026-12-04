"""Offline tests for the M5 rules:  python -m pytest analyzer/tests -q

Synthetic repositories exercise each rule in isolation; if lab results are present in
results/, the real-data Gate 2 check runs too.
"""
import datetime as dt
import glob
import sqlite3
from pathlib import Path

import pytest

from analyzer import analyze_path
from analyzer.rules import stale_threshold, wait_category
from analyzer import score

T0 = dt.datetime(2026, 1, 1, 10, 0, 0)
DB = "AppDB"


class Builder:
    """Writes a repository in the collector's format, one snapshot per minute."""

    def __init__(self, path, minutes=30):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE snapshots (snapshot_id INTEGER PRIMARY KEY, started_at_utc TEXT, finished_at_utc TEXT,
                                    label TEXT, collector_version TEXT, login_name TEXT, product_version TEXT,
                                    databases TEXT, queries_ok INTEGER, queries_failed INTEGER);
            CREATE TABLE lab_fault_log (fault TEXT, action TEXT, at_utc TEXT);""")
        for i in range(minutes):
            t = (T0 + dt.timedelta(minutes=i)).isoformat(sep=" ")
            self.db.execute("INSERT INTO snapshots (snapshot_id, started_at_utc, finished_at_utc) VALUES (?, ?, ?)",
                            (i + 1, t, t))
        self.minutes = minutes

    def insert(self, table, rows):
        cols = list(dict.fromkeys(c for r in rows for c in r))
        self.db.execute(f'CREATE TABLE IF NOT EXISTS "{table}" ({", ".join(chr(34) + c + chr(34) for c in cols)})')
        have = {r[1] for r in self.db.execute(f'PRAGMA table_info("{table}")')}
        for c in cols:
            if c not in have:
                self.db.execute(f'ALTER TABLE "{table}" ADD COLUMN "{c}"')
        self.db.executemany(f'INSERT INTO "{table}" ({", ".join(chr(34) + c + chr(34) for c in cols)}) '
                            f'VALUES ({", ".join("?" for _ in cols)})', [tuple(r.get(c) for c in cols) for r in rows])

    def query(self, qid, name, plans, text="(@p int)SELECT ?"):
        """plans: {plan_id: dict(shape=, scans=, params=, cells={interval_index: (execs, reads, ms[, tempdb])})}"""
        self.insert("qs_queries", [dict(snapshot_id=self.minutes, database_name=DB, query_id=qid,
                                        schema_name="dbo" if name else None, object_name=name, is_internal=0,
                                        query_text=text)])
        n_iv = self.minutes // 5
        self.insert("qs_intervals", [dict(snapshot_id=self.minutes, database_name=DB, runtime_stats_interval_id=i,
                                          start_time=str(T0 + dt.timedelta(minutes=5 * i)),
                                          end_time=str(T0 + dt.timedelta(minutes=5 * i + 5))) for i in range(n_iv)])
        for pid, p in plans.items():
            self.insert("qs_plans", [dict(snapshot_id=self.minutes, database_name=DB, plan_id=pid, query_id=qid,
                                          plan_shape_hash=p["shape"], scans=p.get("scans", 0), seeks=p.get("seeks", 0),
                                          is_parallel_plan=0, parameter_names=p.get("params"),
                                          operators=p.get("operators", f"Index Seek(dbo.{p.get('table', 'T')}.IX)"),
                                          implicit_converts=p.get("converts"), initial_compile_time=str(T0))])
            self.insert("qs_runtime_stats", [
                dict(snapshot_id=self.minutes, database_name=DB, runtime_stats_id=pid * 100 + i, plan_id=pid,
                     runtime_stats_interval_id=i, count_executions=c[0], avg_logical_reads=c[1],
                     avg_duration_us=c[2] * 1000, avg_cpu_us=c[2] * 1000,
                     avg_tempdb_pages=c[3] if len(c) > 3 else 0, avg_memory_grant_pages=16)
                for i, c in p["cells"].items()])

    def close(self):
        self.db.commit()
        self.db.close()
        return self.path


def healthy(n):
    return {i: (500, 100, 0.5) for i in range(n)}


# ------------------------------------------------------------------------------ unit
def test_stale_threshold_matches_sql_server_2016_rule():
    assert stale_threshold(1000) == pytest.approx(700)            # 500 + 20%
    assert stale_threshold(1_000_000) == pytest.approx(31_622.8, rel=1e-3)   # sqrt(1000 n)


def test_wait_categories_skip_benign_waits():
    assert wait_category("SLEEP_TASK") is None and wait_category("WAITFOR") is None
    assert wait_category("LCK_M_IS") == "Lock" and wait_category("CXSYNC_PORT") == "Parallelism"
    assert wait_category("PAGEIOLATCH_SH") == "Buffer IO" and wait_category("SOS_SCHEDULER_YIELD") == "CPU"


# ------------------------------------------------------------------------------ rules 1 + 2
def test_new_plan_shape_without_cause_is_parameter_sniffing(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, "usp_Get", {
        10: dict(shape="seek", seeks=2, params="@p", cells={i: (500, 100, 0.5) for i in range(4)}),
        11: dict(shape="scan", scans=1, params="@p", cells={i: (500, 30000, 80.0) for i in range(4, 6)}),
    })
    _, fs = analyze_path(b.close())
    rules = {f.rule_id for f in fs if f.status == "new"}
    assert rules == {1, 2}
    r1 = next(f for f in fs if f.rule_id == 1)
    assert r1.data["causes"] == ["parameter_sensitive"] and r1.data["good_plans"] == [10]
    assert any("sp_query_store_force_plan @query_id = 1, @plan_id = 10" in r for r in r1.recommendation)


def test_same_shape_cost_explosion_is_flagged_as_estimate_problem(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, "usp_Events", {
        10: dict(shape="seek", seeks=2, cells={i: (500, 2, 0.1) for i in range(4)}),
        12: dict(shape="seek", seeks=2, cells={i: (100, 900000, 900.0) for i in range(4, 6)}),
    }, text="SELECT ?")
    _, fs = analyze_path(b.close())
    r1 = next(f for f in fs if f.rule_id == 1)
    assert "same plan shape" in r1.title
    assert not any(f.rule_id == 2 for f in fs)       # not parameterized and same shape: not sniffing


def test_cheap_plan_flip_is_not_a_regression(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, "usp_Get", {
        10: dict(shape="a", params="@p", cells={i: (500, 100, 0.5) for i in range(4)}),
        11: dict(shape="b", params="@p", cells={i: (500, 180, 0.9) for i in range(4, 6)}),
    })
    _, fs = analyze_path(b.close())
    assert fs == []


def test_first_plan_of_a_new_query_needs_history(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, "usp_New", {10: dict(shape="a", cells={i: (500, 90000, 50.0) for i in range(4, 6)})})
    _, fs = analyze_path(b.close())
    assert fs == []


# ------------------------------------------------------------------------------ rules 3 + 4
def test_index_drop_explains_regression_and_missing_index(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    rows = []
    for sid in range(1, 31):
        rows.append(dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="T", index_id=1,
                         index_name="PK_T", key_columns="Id"))
        if sid < 21:
            rows.append(dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="T", index_id=2,
                             index_name="IX_T_Cust", key_columns="CustomerID"))
    b.insert("indexes", rows)
    b.insert("missing_indexes", [dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="T",
                                      equality_columns="[CustomerID]", inequality_columns=None,
                                      included_columns="[OrderDate]", user_seeks=100 * (sid - 20), user_scans=0,
                                      avg_total_user_cost=1.0, avg_user_impact=99.0) for sid in range(21, 31)])
    b.query(1, "usp_ByCust", {
        10: dict(shape="seek", seeks=2, params="@p", cells={i: (500, 200, 0.3) for i in range(4)}),
        11: dict(shape="scan", scans=1, params="@p", cells={i: (500, 700, 14.0) for i in range(4, 6)}),
    })
    _, fs = analyze_path(b.close())
    mi = next(f for f in fs if f.rule_id == 4)
    assert mi.status == "new" and mi.severity == "high" and "IX_T_Cust" in mi.title
    assert mi.recommendation[0].startswith("CREATE INDEX IX_T_Cust ON dbo.T (CustomerID) INCLUDE (OrderDate)")
    r1 = next(f for f in fs if f.rule_id == 1)
    assert r1.data["causes"] == ["index_dropped"] and mi.key in r1.related
    assert not any(f.rule_id == 2 for f in fs)       # the index drop explains it, so not sniffing


def test_stale_stats_new_vs_standing(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    rows = []
    for sid in range(1, 31):
        mod = 0 if sid < 15 else 300000
        rows.append(dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="Events", stats_id=1,
                         stats_name="IX_Type", no_recompute=1, last_updated="2026-01-01 09:00:00",
                         modification_counter=mod, table_rows=200000 + mod))
        rows.append(dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="Old", stats_id=1,
                         stats_name="PK_Old", no_recompute=0, last_updated="2016-01-01 09:00:00",
                         modification_counter=9000, table_rows=10000))
        rows.append(dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="Empty", stats_id=1,
                         stats_name="PK_Empty", no_recompute=0, last_updated=None,
                         modification_counter=10**6, table_rows=10**6))
    b.insert("stats_meta", rows)
    _, fs = analyze_path(b.close())
    by_table = {f.object: f for f in fs if f.rule_id == 3}
    assert by_table["dbo.Events"].status == "new" and by_table["dbo.Events"].severity == "high"
    assert "dbo.Old" not in by_table                   # auto-update will refresh it on next use
    assert "dbo.Empty" not in by_table                 # never built is not "stale"


# ------------------------------------------------------------------------------ rules 6 + 9
def test_blocking_episode_and_lock_wait_shift_are_linked(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    blk = []
    for sid, w in ((21, 9000), (22, 70000), (23, 130000)):
        blk.append(dict(snapshot_id=sid, session_id=90, blocking_session_id=0, is_blocker=1, session_status="sleeping",
                        open_transaction_count=1, wait_type=None, program_name="App", statement_text="UPDATE ?"))
        for s in (60, 61, 62):
            blk.append(dict(snapshot_id=sid, session_id=s, blocking_session_id=90, is_blocker=0,
                            wait_type="LCK_M_S", wait_time_ms=w, object_name="dbo.usp_Read", wait_resource="OBJECT: 5:1:0"))
    b.insert("blocking", blk)
    waits = []
    total = 0
    for sid in range(1, 31):
        total += 130000 if sid == 24 else 50
        waits.append(dict(snapshot_id=sid, wait_type="LCK_M_S", wait_time_ms=total, waiting_tasks_count=sid))
        waits.append(dict(snapshot_id=sid, wait_type="SLEEP_TASK", wait_time_ms=sid * 10**6, waiting_tasks_count=sid))
    b.insert("wait_stats", waits)
    _, fs = analyze_path(b.close())
    blocking = next(f for f in fs if f.rule_id == 6)
    shift = next(f for f in fs if f.rule_id == 9)
    assert blocking.status == "new" and blocking.data["sessions"] == [60, 61, 62]
    assert "open transaction" in blocking.title and shift.object == "wait:Lock"
    assert blocking.key in shift.related
    assert not any(f.object == "wait:Other" for f in fs)   # SLEEP_TASK is benign


def test_wait_counter_reset_is_not_a_shift(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.insert("wait_stats", [dict(snapshot_id=sid, wait_type="PAGEIOLATCH_SH",
                                 wait_time_ms=(sid if sid < 15 else sid - 14) * 1000) for sid in range(1, 31)])
    _, fs = analyze_path(b.close())
    assert fs == []


def test_until_cuts_off_query_store_by_interval_end(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, "usp_Get", {
        10: dict(shape="seek", seeks=2, params="@p", cells={i: (500, 100, 0.5) for i in range(4)}),
        11: dict(shape="scan", scans=1, params="@p", cells={i: (500, 30000, 80.0) for i in range(4, 6)}),
    })
    path = b.close()
    _, before = analyze_path(path, until=str(T0 + dt.timedelta(minutes=21)))
    _, after = analyze_path(path, until=str(T0 + dt.timedelta(minutes=25)))
    assert before == [] and {f.rule_id for f in after} == {1, 2}


# ------------------------------------------------------------------------------ rules 5, 7, 8, 10, 11
CONV = '[{"issue": "Seek Plan", "to_type": "nvarchar(20)", "table": "dbo.Accounts", "column": "Code"}]'


def test_implicit_conversion_new_query_with_cheap_sibling(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, None, {10: dict(shape="seek", seeks=1, cells=healthy(6))},
            text="(@c varchar(20))SELECT Id FROM dbo.Accounts WHERE Code = @c")
    b.query(2, None, {20: dict(shape="scan", scans=1, converts=CONV, operators="Index Scan(dbo.Accounts.IX_Code)",
                               cells={i: (500, 3000, 25.0) for i in range(4, 6)})},
            text="(@c nvarchar(20))SELECT Id FROM dbo.Accounts WHERE Code = @c")
    _, fs = analyze_path(b.close())
    f = next(f for f in fs if f.rule_id == 5)
    assert f.status == "new" and "dbo.Accounts.Code" in f.objects
    assert any("varchar(20)" in e and "100 reads" in e for e in f.evidence)


def test_spill_on_same_plan_is_new(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    cells = {i: (100, 5000, 40.0, 0) for i in range(4)}
    cells.update({i: (100, 5000, 120.0, 2560) for i in range(4, 6)})
    b.query(1, "usp_Top", {10: dict(shape="sort", operators="Top N Sort > Clustered Index Scan(dbo.Notes.PK)", cells=cells)})
    _, fs = analyze_path(b.close())
    f = next(f for f in fs if f.rule_id == 7)
    assert f.status == "new" and "20.0 MB" in f.title and "Top N Sort" in f.title


def _index_rows(sid, name, keys, writes=0, reads=0, unique=0):
    return dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="Acc", index_id=hash(name) % 100,
                index_name=name, type_desc="NONCLUSTERED", is_unique=unique, is_primary_key=0, is_disabled=0,
                has_filter=0, key_columns=keys, user_seeks=reads, user_scans=0, user_lookups=0, user_updates=writes)


def test_duplicate_and_write_only_indexes_created_in_window(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    rows = []
    for sid in range(1, 31):
        rows.append(_index_rows(sid, "IX_Code", "Code", writes=10, reads=sid * 50))
        if sid >= 21:
            rows.append(_index_rows(sid, "IX_Code_Dup", "Code"))
            rows.append(_index_rows(sid, "IX_Balance", "Balance", writes=(sid - 20) * 100))
    b.insert("indexes", rows)
    _, fs = analyze_path(b.close())
    hyg = {f.data["kind"]: f for f in fs if f.rule_id == 8}
    assert hyg["duplicate"].status == "new" and "dbo.Acc.IX_Code_Dup" in hyg["duplicate"].objects
    assert hyg["duplicate"].recommendation[0].startswith("DROP INDEX IX_Code_Dup ON dbo.Acc")
    assert hyg["unused"].status == "new" and "dbo.Acc.IX_Balance" in hyg["unused"].objects
    deploy = [f for f in fs if f.rule_id == 11]
    assert deploy and hyg["duplicate"].key in deploy[0].related     # the DDL explains the hygiene findings


def test_fragmentation_crossing_threshold(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.insert("index_frag", [dict(snapshot_id=sid, database_name=DB, schema_name="dbo", table_name="G", index_id=1,
                                 index_name="PK_G", avg_fragmentation_pct=0.5 if sid < 20 else 98.0,
                                 page_count=1700 if sid < 20 else 3400) for sid in (1, 6, 11, 16, 21, 26)])
    _, fs = analyze_path(b.close())
    f = next(f for f in fs if f.rule_id == 8)
    assert f.status == "new" and "PK_G" in f.title and any("page splits" in e for e in f.evidence)


def test_config_change_and_standing_defaults(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    cfg = []
    for sid in range(1, 31):
        cfg.append(dict(snapshot_id=sid, configuration_id=1544, name="max server memory (MB)",
                        value_in_use="2147483647" if sid < 21 else "2048"))
        cfg.append(dict(snapshot_id=sid, configuration_id=1538, name="cost threshold for parallelism", value_in_use="5"))
    b.insert("server_config", cfg)
    b.insert("server_info", [dict(snapshot_id=sid, cpu_count=4, physical_memory_kb=16 * 1024 * 1024) for sid in range(1, 31)])
    _, fs = analyze_path(b.close())
    change = next(f for f in fs if f.rule_id == 10 and f.status == "new")
    assert change.severity == "high" and "2147483647 to 2048" in change.title and "16,384 MB" in change.title
    assert "sp_configure 'max server memory (MB)', 2147483647" in change.recommendation[0]
    standing = [f for f in fs if f.rule_id == 10 and f.status == "standing"]
    assert [f.object for f in standing] == ["config:cost threshold for parallelism"]   # memory changed, so not standing


def test_deploy_regression_across_new_query_ids(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.query(1, "usp_Recent", {10: dict(shape="seek", seeks=1, cells={i: (300, 20, 0.3) for i in range(4)})})
    b.query(2, "usp_Recent", {20: dict(shape="scan", scans=1, cells={i: (300, 900, 30.0) for i in range(4, 6)})})
    b.insert("objects", [dict(snapshot_id=sid, database_name=DB, object_id=7, schema_name="dbo", object_name="usp_Recent",
                              type="P", create_date_utc="2025-01-01 00:00:00",
                              modify_date_utc="2025-01-01 00:00:00" if sid < 21 else str(T0 + dt.timedelta(minutes=19, seconds=30)),
                              definition_hash="0xAA" if sid < 21 else "0xBB") for sid in range(1, 31)])
    _, fs = analyze_path(b.close())
    f = next(f for f in fs if f.rule_id == 11)
    assert f.object == "dbo.usp_Recent" and "Deploy regressed" in f.title and f.severity in ("high", "medium")
    assert not any(f.rule_id == 1 for f in fs)       # new statements, so not a plan regression


def test_sp_recompile_like_modify_without_code_change_is_quiet(tmp_path):
    b = Builder(tmp_path / "r.sqlite")
    b.insert("objects", [dict(snapshot_id=sid, database_name=DB, object_id=7, schema_name="dbo", object_name="usp_X",
                              type="P", modify_date_utc=str(T0 + dt.timedelta(minutes=sid // 21 * 20)),
                              definition_hash="0xAA") for sid in range(1, 31)])
    _, fs = analyze_path(b.close())
    assert fs == []


# ------------------------------------------------------------------------------ real lab data
LAB = sorted(glob.glob("results/*/repository.sqlite"))


# Runs recorded with a lab defect (fixed in the lab since): kept for the record, not scored.
LAB_DEFECT_RUNS = {
    "47275345812": "Phase 2 lab defects: f4 table lock stalled the workload (f2 starved), "
                   "TopNotes spilled in the baseline (f6), sequential GUID baseline never split (f8)",
    "47281473945": "missing GO after usp_TouchStock: Lab.Switches never created, workload died at start",
    "47287086613": "f9 RECONFIGURE flushed the plan cache 6 s after f2 sniffed (f2); TOP(@k) sorted all rows "
                   "with a large grant, so f6 never spilled",
}


@pytest.mark.skipif(not LAB, reason="no lab repositories in results/")
@pytest.mark.parametrize("path", LAB)
def test_gate2_on_lab_runs(path):
    if not score.injections(path):
        pytest.skip("repository has no fault log")
    if any(run in path for run in LAB_DEFECT_RUNS):
        pytest.xfail(LAB_DEFECT_RUNS[next(r for r in LAB_DEFECT_RUNS if r in path)])
    assert score.score(path, out=lambda *_: None)


# ------------------------------------------------------------------ lab SQL sanity
LAB_SQL = sorted(Path(__file__).resolve().parents[2].glob("lab/sql/**/*.sql"))


@pytest.mark.parametrize("path", LAB_SQL, ids=lambda p: p.name)
def test_lab_sql_one_module_per_batch(path):
    """CREATE PROCEDURE/FUNCTION/VIEW/TRIGGER must be alone in its batch: without a GO after
    it, everything up to the next GO becomes part of the module (Phase 2: Lab.Switches ended
    up inside usp_TouchStock and the workload died at start)."""
    import re
    batches = re.split(r"(?im)^\s*GO\s*$", path.read_text(encoding="utf-8"))
    create = re.compile(r"(?im)^\s*CREATE\s+(OR\s+ALTER\s+)?(PROC|PROCEDURE|FUNCTION|VIEW|TRIGGER)\b")
    for i, b in enumerate(batches):
        code = re.sub(r"--[^\n]*", "", b)
        if create.search(code):
            later = re.split(r"(?i)\bAS\b", code, maxsplit=1)[1] if re.search(r"(?i)\bAS\b", code) else ""
            assert not re.search(r"(?im)^\s*CREATE\s+(TABLE|INDEX|SCHEMA)\b", later), \
                f"{path.name} batch {i}: a module swallows a CREATE TABLE/INDEX; add GO after the module"
            assert len(create.findall(code)) == 1, f"{path.name} batch {i}: two modules in one batch"


@pytest.mark.skipif(not Path("results/47302609469/repository.sqlite").exists(), reason="lab run not present")
def test_regression_onset_is_not_dated_early():
    """f2 and f6 were injected at 09:22:36-37. A new plan is dated by its first execution;
    a slowdown on an existing plan by the first interval that is itself slow (it was dated
    09:10 before, because later slow intervals pulled the running average over the line)."""
    from analyzer import analyze_path
    _, fs = analyze_path("results/47302609469/repository.sqlite")
    titles = {f.object: f.title for f in fs if f.rule_id == 1}
    assert "since 2026-12-04 09:22 (new plan shape)" in titles["Lab.usp_GetOrdersByCustomer"]
    assert "since the 2026-12-04 09:20-09:25 Query Store interval" in titles["Lab.usp_TopNotes"]
