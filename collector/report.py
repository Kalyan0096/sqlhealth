"""M4 evidence report: what the repository holds and whether each lab fault is visible in it.

    python -m collector.report repository.sqlite > results/07_collector_report.txt
"""
import sqlite3
import sys


def section(db, title, sql, params=()):
    print(f"\n--- {title}")
    try:
        cur = db.execute(sql, params)
    except sqlite3.Error as e:
        print(f"  (not available: {e})")
        return []
    rows = cur.fetchall()
    cols = [d[0] for d in cur.description]
    widths = [max(len(str(c)), *(len(_fmt(r[i])) for r in rows)) if rows else len(c) for i, c in enumerate(cols)]
    widths = [min(w, 60) for w in widths]
    print("  " + "  ".join(str(c).ljust(w) for c, w in zip(cols, widths)))
    for r in rows:
        print("  " + "  ".join(_fmt(v)[:60].ljust(w) for v, w in zip(r, widths)))
    if not rows:
        print("  (no rows)")
    return rows


def _fmt(v):
    if isinstance(v, float):
        return f"{v:,.1f}"
    return "" if v is None else " ".join(str(v).split())


def main(path):
    db = sqlite3.connect(path)
    print(f"M4 collector report: {path}")
    section(db, "1. Snapshots", """
        SELECT COUNT(*) AS snapshots, MIN(started_at_utc) AS first_utc, MAX(started_at_utc) AS last_utc,
               MAX(login_name) AS login, MAX(product_version) AS version,
               SUM(queries_failed) AS failed_queries
        FROM snapshots""")
    section(db, "2. Query runs by status", """
        SELECT query_name, status, COUNT(*) AS runs, SUM(row_count) AS rows_written,
               CAST(AVG(elapsed_ms) AS INT) AS avg_ms, MAX(error) AS sample_error
        FROM query_runs GROUP BY query_name, status ORDER BY query_name, status""")
    section(db, "3. Repository size by table", " UNION ALL ".join(
        f"SELECT '{t}' AS table_name, COUNT(*) AS rows_ FROM \"{t}\""
        for (t,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN "
                               "('meta','sqlite_sequence') ORDER BY name")))
    section(db, "4. Lab ground truth (Lab.FaultLog, exported by sa)",
            "SELECT fault, action, at_utc FROM lab_fault_log ORDER BY at_utc")

    # Per-interval view: this is what M5 compares, instead of blended averages.
    section(db, "5. Lab procs per Query Store interval and plan (M5 input)", """
        SELECT q.object_name AS proc, i.start_time AS interval_utc, p.plan_id,
               p.plan_shape_hash AS shape, SUM(rs.count_executions) AS execs,
               ROUND(SUM(rs.avg_logical_reads * rs.count_executions) / SUM(rs.count_executions), 1) AS avg_reads,
               ROUND(SUM(rs.avg_duration_us * rs.count_executions) / SUM(rs.count_executions) / 1000.0, 2) AS avg_ms
        FROM qs_runtime_stats rs
        JOIN qs_plans p   ON p.database_name = rs.database_name AND p.plan_id = rs.plan_id
        JOIN qs_queries q ON q.database_name = p.database_name AND q.query_id = p.query_id
        JOIN qs_intervals i ON i.database_name = rs.database_name
                           AND i.runtime_stats_interval_id = rs.runtime_stats_interval_id
        WHERE q.schema_name = 'Lab' AND q.object_name <> 'usp_RunWorkload'
        GROUP BY q.object_name, i.start_time, p.plan_id ORDER BY q.object_name, i.start_time, p.plan_id""")

    print("\n=== Fault evidence (each should show rows)")
    section(db, "f1 missing index: index list for Sales.Orders, first vs last snapshot", """
        SELECT snapshot_id, index_name, key_columns FROM indexes
        WHERE schema_name = 'Sales' AND table_name = 'Orders'
          AND snapshot_id IN ((SELECT MIN(snapshot_id) FROM indexes), (SELECT MAX(snapshot_id) FROM indexes))
        ORDER BY snapshot_id, index_name""")
    section(db, "f1 missing index: DMV suggestions on Sales.Orders (latest snapshot)", """
        SELECT equality_columns, inequality_columns, included_columns, user_seeks, user_scans,
               ROUND(avg_user_impact, 1) AS impact
        FROM missing_indexes WHERE table_name = 'Orders'
          AND snapshot_id = (SELECT MAX(snapshot_id) FROM missing_indexes)""")
    section(db, "f1/f2: plans whose XML carries a missing-index hint", """
        SELECT q.object_name, p.plan_id, p.missing_indexes, p.operators
        FROM qs_plans p JOIN qs_queries q ON q.database_name = p.database_name AND q.query_id = p.query_id
        WHERE p.missing_index_count > 0 AND q.schema_name IN ('Lab', 'Sales') LIMIT 10""")
    section(db, "f2 parameter sniffing: plans per Lab proc", """
        SELECT q.object_name, COUNT(DISTINCT p.plan_id) AS plans, COUNT(DISTINCT p.plan_shape_hash) AS shapes,
               GROUP_CONCAT(DISTINCT p.scans || ' scans/' || p.seeks || ' seeks') AS shape_summary,
               MAX(p.parameter_names) AS parameter_names
        FROM qs_plans p JOIN qs_queries q ON q.database_name = p.database_name AND q.query_id = p.query_id
        WHERE q.schema_name = 'Lab' GROUP BY q.object_name""")
    section(db, "f3 stale stats: Lab.Events statistics, first vs last snapshot", """
        SELECT snapshot_id, stats_name, no_recompute, last_updated, modification_counter, table_rows
        FROM stats_meta WHERE schema_name = 'Lab' AND table_name = 'Events'
          AND snapshot_id IN ((SELECT MIN(snapshot_id) FROM stats_meta), (SELECT MAX(snapshot_id) FROM stats_meta))
        ORDER BY snapshot_id, stats_id""")
    section(db, "f3: dm_db_stats_properties as the collector (expected 0 rows or denied)",
            "SELECT status, COUNT(*) AS runs, SUM(row_count) AS rows_returned FROM query_runs "
            "WHERE query_name = 'stats_props_probe' GROUP BY status")
    section(db, "f4 blocking: live blocking captured by snapshots", """
        SELECT b.snapshot_id, s.started_at_utc, b.session_id, b.blocking_session_id, b.is_blocker,
               b.wait_type, b.wait_time_ms, b.object_name, SUBSTR(b.statement_text, 1, 60) AS stmt
        FROM blocking b JOIN snapshots s ON s.snapshot_id = b.snapshot_id
        ORDER BY b.snapshot_id, b.is_blocker DESC, b.session_id LIMIT 40""")
    section(db, "f4: Query Store Lock waits per interval", """
        SELECT i.start_time AS interval_utc, q.object_name, SUM(w.total_wait_ms) AS lock_wait_ms
        FROM qs_wait_stats w
        JOIN qs_plans p ON p.database_name = w.database_name AND p.plan_id = w.plan_id
        JOIN qs_queries q ON q.database_name = p.database_name AND q.query_id = p.query_id
        JOIN qs_intervals i ON i.database_name = w.database_name
                           AND i.runtime_stats_interval_id = w.runtime_stats_interval_id
        WHERE w.wait_category = 'Lock' GROUP BY i.start_time, q.object_name ORDER BY 1, 2""")
    section(db, "f4: server LCK_M_* wait growth, first to last snapshot", """
        SELECT l.wait_type, l.wait_time_ms - COALESCE(f.wait_time_ms, 0) AS wait_ms_delta,
               l.waiting_tasks_count - COALESCE(f.waiting_tasks_count, 0) AS waits_delta
        FROM wait_stats l
        LEFT JOIN wait_stats f ON f.wait_type = l.wait_type
              AND f.snapshot_id = (SELECT MIN(snapshot_id) FROM wait_stats)
        WHERE l.snapshot_id = (SELECT MAX(snapshot_id) FROM wait_stats) AND l.wait_type LIKE 'LCK_M_%'
          AND l.wait_time_ms - COALESCE(f.wait_time_ms, 0) > 0
        ORDER BY wait_ms_delta DESC""")
    section(db, "Privacy check: redacted query text sample (no literal values should appear)", """
        SELECT object_name, SUBSTR(REPLACE(REPLACE(query_text, CHAR(10), ' '), CHAR(13), ' '), 1, 110) AS query_text
        FROM qs_queries WHERE query_text LIKE '%?%' ORDER BY object_name IS NULL, query_id LIMIT 8""")


if __name__ == "__main__":
    main(sys.argv[1])
