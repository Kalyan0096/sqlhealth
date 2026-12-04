"""Loads a collector repository into plain Python structures for the rules.

Everything is read once. `until` cuts the data off at a point in time, so the same
repository can be analysed "as it looked" at any moment (Gate 2 uses this to prove the
rules stay quiet on the healthy baseline). `since` (or `hours`) starts the window later, so a
long pilot repository can be analysed a day at a time; Query Store baselines still use the
history before the window.
"""
import datetime as dt
import re
import sqlite3
from collections import defaultdict

OBJ_RE = re.compile(r"\(([^().]+)\.([^().]+)\.[^()]+\)")   # "Index Seek(Sales.Orders.IX)" -> Sales.Orders


def ts(v):
    """Repository timestamps are UTC strings; keep the first 19 chars (drops fractions/offsets)."""
    if v is None:
        return None
    if isinstance(v, dt.datetime):
        return v
    return dt.datetime.fromisoformat(str(v)[:19].replace("T", " "))


def fmt(t):
    return t.strftime("%Y-%m-%d %H:%M") if t else "?"


def plan_tables(operators):
    return {f"{s}.{t}" for s, t in OBJ_RE.findall(operators or "")}


class Repo:
    def __init__(self, path, until=None, since=None, hours=None):
        self.path = path
        self.until = ts(until) if until else None
        self.since = ts(since) if since else None
        self.hours = hours
        db = sqlite3.connect(path)
        db.row_factory = sqlite3.Row
        self.db = db
        self.tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self._load_snapshots()
        self._load_query_store()

    # ------------------------------------------------------------------ helpers
    def rows(self, table, where="", params=()):
        """Rows of a per-snapshot table, limited to snapshots inside the cut-off."""
        if table not in self.tables:
            return []
        ids = ",".join(str(s) for s in self.snap_time) or "-1"
        sql = f'SELECT * FROM "{table}" WHERE snapshot_id IN ({ids}) {("AND " + where) if where else ""}'
        return [dict(r) for r in self.db.execute(sql, params)]

    def last_collected(self, table, db):
        """Latest snapshot inside the cut-off whose collection of `table` for `db` succeeded.

        Metadata tables (indexes, stats_meta, partition_stats, objects) may be collected less often
        than every snapshot (SHI_META_EVERY_MIN), so "the current state" is the latest collection,
        not the last snapshot. Falls back to the last snapshot for repositories without query_runs."""
        cache = self.__dict__.setdefault("_lc_cache", {})
        if (table, db) not in cache:
            sid = None
            if "query_runs" in self.tables:
                ids = ",".join(str(s) for s in self.snap_time) or "-1"
                r = self.db.execute(f"SELECT MAX(snapshot_id) FROM query_runs WHERE query_name = ? AND status = 'ok' "
                                    f"AND database_name IS ? AND snapshot_id IN ({ids})", (table, db)).fetchone()
                sid = r[0] if r else None
            cache[(table, db)] = sid if sid is not None else (self.snap_ids[-1] if self.snap_ids else None)
        return cache[(table, db)]

    def keyed_rows(self, table):
        """Rows of a keyed (upsert) Query Store table. Their snapshot_id is the LAST snapshot that
        touched them, so it can't be used for a cut-off; callers filter by interval end instead."""
        if table not in self.tables:
            return []
        return [dict(r) for r in self.db.execute(f'SELECT * FROM "{table}"')]

    def by_snapshot_cached(self, table):
        cache = self.__dict__.setdefault("_bs_cache", {})
        if table not in cache:
            cache[table] = self.by_snapshot(table)
        return cache[table]

    def by_snapshot(self, table):
        out = defaultdict(list)
        for r in self.rows(table):
            out[r["snapshot_id"]].append(r)
        return out

    @property
    def start(self):
        return self.snap_time[self.snap_ids[0]] if self.snap_ids else None

    @property
    def end(self):
        return self.snap_time[self.snap_ids[-1]] if self.snap_ids else None

    # ------------------------------------------------------------------ loading
    def _load_snapshots(self):
        self.snap_time = {}
        for r in self.db.execute("SELECT snapshot_id, started_at_utc FROM snapshots "
                                 "WHERE finished_at_utc IS NOT NULL ORDER BY snapshot_id"):
            t = ts(r["started_at_utc"])
            if self.until is None or t <= self.until:
                self.snap_time[r["snapshot_id"]] = t
        if self.hours and self.snap_time:
            since = max(self.snap_time.values()) - dt.timedelta(hours=self.hours)
            self.since = max(self.since, since) if self.since else since
        if self.since and self.snap_time:
            # Start at the latest snapshot at or before `since` that collected the metadata tables, so
            # the window's first snapshot is complete (SHI_META_EVERY_MIN) and "standing" stays standing.
            full = {r[0] for r in self.db.execute(
                "SELECT DISTINCT snapshot_id FROM query_runs WHERE query_name = 'indexes' AND status = 'ok'")} \
                if "query_runs" in self.tables else set(self.snap_time)
            starts = [sid for sid, t in self.snap_time.items() if t <= self.since and sid in full]
            first = max(starts) if starts else min(self.snap_time)
            self.snap_time = {sid: t for sid, t in self.snap_time.items() if sid >= first}
        self.snap_ids = sorted(self.snap_time)

    def _load_query_store(self):
        """Query Store rows are upserts keyed by interval, so each holds the interval's final
        numbers. With a cut-off, only intervals that had ended by then are kept."""
        self.intervals = {}
        for r in self.keyed_rows("qs_intervals"):
            s, e = ts(r["start_time"]), ts(r["end_time"])
            if self.until is None or e <= self.until:
                self.intervals[(r["database_name"], r["runtime_stats_interval_id"])] = (s, e)
        self.queries = {(r["database_name"], r["query_id"]): r for r in self._latest("qs_queries", ("query_id",))}
        self.plans = {(r["database_name"], r["plan_id"]): r for r in self._latest("qs_plans", ("plan_id",))}
        for p in self.plans.values():
            p["tables"] = plan_tables(p.get("operators"))
        # (db, plan_id) -> {interval_start: stats}; execution types merged
        agg = defaultdict(lambda: defaultdict(lambda: dict(execs=0, reads=0.0, dur=0.0, cpu=0.0,
                                                           tempdb=0.0, grant=0.0)))
        for r in self.keyed_rows("qs_runtime_stats"):
            iv = self.intervals.get((r["database_name"], r["runtime_stats_interval_id"]))
            if not iv or (r["database_name"], r["plan_id"]) not in self.plans:
                continue
            n = r["count_executions"] or 0
            a = agg[(r["database_name"], r["plan_id"])][iv[0]]
            a["execs"] += n
            a["reads"] += (r["avg_logical_reads"] or 0) * n
            a["dur"] += (r["avg_duration_us"] or 0) * n / 1000.0
            a["cpu"] += (r["avg_cpu_us"] or 0) * n / 1000.0
            a["tempdb"] += (r.get("avg_tempdb_pages") or 0) * n          # 8 KB pages
            a["grant"] += (r.get("avg_memory_grant_pages") or 0) * n
            fe = ts(r["first_execution_time"]) if r.get("first_execution_time") else None
            if fe and n and (a.get("first_exec") is None or fe < a["first_exec"]):
                a["first_exec"] = fe                                    # first run of this plan in the interval
        self.plan_intervals = {k: dict(v) for k, v in agg.items()}
        # Query Store lock waits per (db, plan_id, interval start)
        self.qs_waits = defaultdict(float)
        for r in self.keyed_rows("qs_wait_stats"):
            iv = self.intervals.get((r["database_name"], r["runtime_stats_interval_id"]))
            if iv:
                self.qs_waits[(r["database_name"], r["plan_id"], iv[0], r["wait_category"])] += r["total_wait_ms"] or 0

    def _latest(self, table, key):
        """Keyed tables hold one row per key; keep it (the row is the latest upsert)."""
        out = {}
        for r in self.keyed_rows(table):
            out[(r["database_name"],) + tuple(r[k] for k in key)] = r
        return list(out.values())

    # ------------------------------------------------------------------ derived
    def query_label(self, db, query_id):
        q = self.queries.get((db, query_id)) or {}
        if q.get("object_name"):
            return f"{q.get('schema_name')}.{q['object_name']}"
        return f"query {query_id}"

    def index_timeline(self):
        """{(db, schema.table): {snapshot_id: {index_name: key_columns}}}"""
        out = defaultdict(lambda: defaultdict(dict))
        for r in self.rows("indexes"):
            if r.get("index_name"):
                out[(r["database_name"], f"{r['schema_name']}.{r['table_name']}")][r["snapshot_id"]][r["index_name"]] = \
                    [c.strip() for c in (r.get("key_columns") or "").split(",") if c.strip()]
        return out

    def interval_end(self, db, start):
        for (d, _), (s, e) in self.intervals.items():
            if d == db and s == start:
                return e
        return start

    def schema_changes(self):
        """Indexes that disappeared or appeared between consecutive snapshots."""
        changes = []
        for (db, table), snaps in self.index_timeline().items():
            prev = None
            for sid in self.snap_ids:
                cur = snaps.get(sid)
                if cur is None:
                    continue
                if prev is not None:
                    for name in prev.keys() - cur.keys():
                        changes.append(dict(db=db, table=table, kind="dropped", index=name,
                                            keys=prev[name], at=self.snap_time[sid]))
                    for name in cur.keys() - prev.keys():
                        changes.append(dict(db=db, table=table, kind="created", index=name,
                                            keys=cur[name], at=self.snap_time[sid]))
                prev = cur
        return changes
