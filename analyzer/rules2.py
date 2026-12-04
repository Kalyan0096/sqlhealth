"""Phase 2 rules: 5 Implicit conversion, 7 tempdb spill, 8 Index hygiene, 10 Configuration
change, 11 Schema change / deploy. Plus the change detectors they share with rules 1-9.

Same principles as rules.py: per-interval Query Store comparisons, "new" only for what was
not true at the first snapshot, and every finding names the evidence it rests on.
"""
import datetime as dt
import json
import re
from collections import defaultdict

from .data import fmt

KB8 = 8 / 1024          # 8 KB pages -> MB

T2 = dict(
    spill_pages=128,            # >= 1 MB of tempdb per execution counts as a spill
    convert_min_reads=1000,     # an implicit conversion matters when the query costs this much ...
    convert_min_ms=5.0,         # ... or this long per call
    unused_min_writes=500,      # an index written this often and never read is "write-only"
    frag_pct=30.0,              # fragmentation worth a look ...
    frag_pages=1000,            # ... on an index at least this big
    link_before_min=10,         # a change explains findings that start up to 10 min before it is seen
)

MODULE_TYPES = {"P", "FN", "IF", "TF", "TR", "V"}

# Settings whose change usually changes performance (anything else is reported as low).
RISKY = {
    "max server memory (MB)": "high", "max degree of parallelism": "high",
    "cost threshold for parallelism": "high", "min memory per query (KB)": "medium",
    "max worker threads": "medium", "optimize for ad hoc workloads": "low",
    "compatibility_level": "high", "auto_update_stats": "high", "auto_create_stats": "medium",
    "rcsi_on": "medium", "forced_parameterization": "high", "qs_state": "high",
    "LEGACY_CARDINALITY_ESTIMATION": "high", "PARAMETER_SNIFFING": "high", "MAXDOP": "high",
    "QUERY_OPTIMIZER_HOTFIXES": "medium", "OPTIMIZE_FOR_AD_HOC_WORKLOADS": "low",
}
DB_INFO_SETTINGS = ("compatibility_level", "auto_update_stats", "auto_create_stats", "auto_update_stats_async",
                    "rcsi_on", "forced_parameterization", "qs_state", "recovery_model")


def _n(v, d=0):
    return "?" if v is None else f"{v:,.{d}f}"


# =============================================================================== change detectors
def object_changes(repo):
    """Created / dropped objects, changed module code (definition hash), altered tables."""
    snaps = repo.by_snapshot("objects")
    out, prev, prev_sid = [], None, None
    for sid in repo.snap_ids:
        rows = snaps.get(sid)
        if not rows:
            continue
        cur = {(r["database_name"], f"{r['schema_name']}.{r['object_name']}"): r for r in rows}
        dbs = {r["database_name"] for r in rows}
        if prev is not None:
            at = repo.snap_time[sid]
            for k, r in cur.items():
                p = prev.get(k)
                when = _t(r.get("modify_date_utc")) or at
                if p is None:
                    if k[0] in {d for d, _ in prev}:
                        out.append(dict(db=k[0], object=k[1], type=r["type"], kind="created",
                                        at=_t(r.get("create_date_utc")) or at, seen=at))
                elif r["type"] in MODULE_TYPES and r.get("definition_hash") != p.get("definition_hash"):
                    out.append(dict(db=k[0], object=k[1], type=r["type"], kind="code changed", at=when, seen=at))
                elif r["type"] == "U" and r.get("modify_date_utc") != p.get("modify_date_utc"):
                    out.append(dict(db=k[0], object=k[1], type="U", kind="altered", at=when, seen=at))
            for k, p in prev.items():
                if k not in cur and k[0] in dbs:
                    out.append(dict(db=k[0], object=k[1], type=p["type"], kind="dropped", at=at, seen=at))
        prev, prev_sid = cur, sid
    return out


def object_names(repo):
    """object_id -> schema.name, to name locked resources (OBJECT: db:id:0)."""
    names = {}
    for r in repo.rows("objects"):
        names[r["object_id"]] = f"{r['schema_name']}.{r['object_name']}"
    return names


def _t(v):
    if not v:
        return None
    return dt.datetime.fromisoformat(str(v)[:19])


# =============================================================================== rule 5
def _split_decl(text):
    """'(@c varchar(20))SELECT ...' -> ('@c varchar(20)', 'SELECT ...'), matching parentheses."""
    t = (text or "").lstrip()
    if not t.startswith("(@"):
        return None, t
    depth = 0
    for i, ch in enumerate(t):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            return t[1:i], t[i + 1:]
    return None, t


def _param_decl(text):
    return _split_decl(text)[0]


def _strip_decl(text):
    return " ".join(_split_decl(text)[1].split()).lower()


def implicit_conversions(ctx):
    from .rules import Finding, _agg
    repo = ctx.repo
    out = []
    by_query = defaultdict(list)
    for (db, pid), p in repo.plans.items():
        conv = [c for c in json.loads(p.get("implicit_converts") or "[]") if c.get("issue") == "Seek Plan"]
        if conv:
            by_query[(db, p["query_id"])].append((pid, conv))
    for (db, qid), plans in by_query.items():
        q = repo.queries.get((db, qid)) or {}
        if q.get("is_internal"):
            continue
        cells = [(s, a) for pid, _ in plans for s, a in repo.plan_intervals.get((db, pid), {}).items() if a["execs"]]
        if not cells:
            continue
        st = _agg(a for _, a in cells)
        if st["execs"] < 20 or (st["reads"] < T2["convert_min_reads"] and st["ms"] < T2["convert_min_ms"]):
            continue
        first = min(s for s, _ in cells)
        last_end = max(repo.interval_end(db, s) for s, _ in cells)
        status = "new" if repo.start and first >= repo.start - dt.timedelta(minutes=1) else "standing"
        # the same statement sent with matching types, if the app also sends that
        text = q.get("query_text") or ""
        sib = None
        for (d2, q2), qq in repo.queries.items():
            if d2 == db and q2 != qid and _strip_decl(qq.get("query_text")) == _strip_decl(text):
                sc = [a for (dd, pid), pp in repo.plans.items() if dd == db and pp["query_id"] == q2
                      for a in repo.plan_intervals.get((dd, pid), {}).values() if a["execs"]]
                if sc:
                    sib = (q2, qq, _agg(sc))
                    break
        hours = max((last_end - first).total_seconds() / 3600, 1 / 12)
        base_ms = sib[2]["ms"] if sib else 0
        extra = max(st["ms"] - base_ms, 0) * st["execs"] / hours / 1000
        sev = "high" if extra >= 300 else "medium" if extra >= 30 else "low"
        conv = plans[0][1][0]
        label = repo.query_label(db, qid)
        if label.startswith("query "):
            label = f"{label} ({' '.join(_strip_decl(text).split())[:50]}…)"
        tables = set().union(*(repo.plans[(db, pid)]["tables"] for pid, _ in plans))
        f = Finding(5, f"5:{db}:{qid}", label,
                    f"{label}: {conv['table']}.{conv['column']} is converted to {conv['to_type']} on every row, "
                    f"so the index can't be seeked ({_n(st['reads'])} reads/call)",
                    sev, status, first, last_end, objects={label, conv["table"], f"{conv['table']}.{conv['column']}"} | tables)
        decl = _param_decl(text)
        f.evidence.append(f"Plan warning PlanAffectingConvert (ConvertIssue=\"Seek Plan\") in plan(s) "
                          f"{', '.join(str(p) for p, _ in plans)}: CONVERT_IMPLICIT({conv['to_type']}, "
                          f"{conv['column']}).")
        if decl:
            f.evidence.append(f"Parameters as the application declares them: {decl}.")
        f.evidence.append(f"{_n(st['execs'])} executions from {fmt(first)}: {_n(st['reads'])} reads and "
                          f"{_n(st['ms'], 1)} ms per call.")
        if sib:
            f.evidence.append(f"The same statement with {_param_decl(sib[1].get('query_text')) or 'other types'} "
                              f"(query {sib[0]}) costs {_n(sib[2]['reads'])} reads and {_n(sib[2]['ms'], 1)} ms per call.")
        f.recommendation.append(f"Send the parameter as the column's type (the column is not {conv['to_type']}); in "
                                "ADO.NET/ORMs that usually means DbType.AnsiString / varchar for varchar columns.")
        f.recommendation.append(f"If {conv['column']} really needs Unicode, change the column to nvarchar instead, "
                                "and rebuild its indexes.")
        f.data = dict(db=db, query_id=qid, table=conv["table"], column=conv["column"], extra_s_per_hour=extra)
        out.append(f)
    return out


# =============================================================================== rule 7
def spills(ctx):
    from .rules import Finding, _agg
    repo = ctx.repo
    out = []
    by_query = defaultdict(lambda: defaultdict(list))
    for (db, pid), cells in repo.plan_intervals.items():
        p = repo.plans[(db, pid)]
        for s, a in cells.items():
            if a["execs"]:
                by_query[(db, p["query_id"])][s].append((pid, a))
    window = dt.timedelta(days=7)
    for (db, qid), per_iv in by_query.items():
        q = repo.queries.get((db, qid)) or {}
        if q.get("is_internal"):
            continue
        starts = sorted(per_iv)
        spill_ivs = [s for s in starts if _agg(a for _, a in per_iv[s])["tempdb"] >= T2["spill_pages"]]
        if not spill_ivs:
            continue
        first = spill_ivs[0]
        during = _agg(a for s in spill_ivs for _, a in per_iv[s])
        if during["execs"] < 20:
            continue
        before = _agg(a for s in starts if first - window <= s < first for _, a in per_iv[s])
        status = "new" if repo.start and first >= repo.start - dt.timedelta(minutes=1) else "standing"
        last_end = max(repo.interval_end(db, s) for s in spill_ivs)
        hours = max((last_end - first).total_seconds() / 3600, 1 / 12)
        extra = max(during["ms"] - (before["ms"] if before["execs"] else 0), 0) * during["execs"] / hours / 1000
        sev = "high" if extra >= 300 else "medium" if status == "new" or extra >= 30 else "low"
        label = repo.query_label(db, qid)
        pids = sorted({pid for s in spill_ivs for pid, _ in per_iv[s]})
        ops = repo.plans[(db, pids[0])].get("operators") or ""
        memop = next((o for o in ("Top N Sort", "Sort", "Hash Match") if o in ops), None)
        tables = set().union(*(repo.plans[(db, pid)]["tables"] for pid in pids))
        f = Finding(7, f"7:{db}:{qid}", label,
                    f"{label} writes {during['tempdb'] * KB8:,.1f} MB to tempdb per call"
                    + (f" ({memop} spilling past its memory grant)" if memop else "")
                    + f", {_n(during['execs'])} calls since {fmt(first)}",
                    sev, status, first, last_end, objects={label} | tables)
        if before["execs"]:
            f.evidence.append(f"Before {fmt(first)}: {before['tempdb'] * KB8:,.1f} MB tempdb, {_n(before['ms'], 1)} ms per "
                              f"call ({_n(before['execs'])} calls). Since: {during['tempdb'] * KB8:,.1f} MB, "
                              f"{_n(during['ms'], 1)} ms.")
        f.evidence.append(f"Memory actually used per call {during['grant'] * KB8:,.1f} MB against "
                          f"{during['tempdb'] * KB8:,.1f} MB written to tempdb: the grant was sized for far fewer rows.")
        if len(pids) == 1 and before["execs"]:
            f.evidence.append(f"Same plan {pids[0]} before and after, so the input grew, not the plan: the "
                              "estimate behind the grant no longer matches what the query is asked for.")
        f.recommendation.append("Fix the row estimate the grant is based on: TOP or predicates on local variables are "
                                "guessed (TOP = 100 rows); pass them as parameters or add OPTION (RECOMPILE).")
        f.recommendation.append("If the estimate can't be fixed, OPTION (MIN_GRANT_PERCENT = n) on this statement; "
                                "memory grant feedback (compat 150+) helps only when sizes are stable.")
        f.data = dict(db=db, query_id=qid, plans=pids, tempdb_mb=during["tempdb"] * KB8, extra_s_per_hour=extra)
        out.append(f)
    return out


# =============================================================================== rule 8
def index_hygiene(ctx):
    from .rules import Finding
    repo = ctx.repo
    created = {(c["db"], c["table"], c["index"]): c["at"] for c in ctx.changes if c["kind"] == "created"}
    series = defaultdict(list)
    for r in repo.rows("indexes"):
        if r.get("index_name"):
            series[(r["database_name"], f"{r['schema_name']}.{r['table_name']}", r["index_name"])].append(r)
    out = []
    current = defaultdict(list)
    for k, rows in series.items():
        rows.sort(key=lambda r: r["snapshot_id"])
        if rows[-1]["snapshot_id"] == repo.last_collected("indexes", k[0]):   # index exists now
            current[(k[0], k[1])].append((k[2], rows))

    def keys(r):
        return [c.strip() for c in (r.get("key_columns") or "").split(",") if c.strip()]

    def reads(r):
        return sum((r.get(c) or 0) for c in ("user_seeks", "user_scans", "user_lookups"))

    for (db, table), idx in current.items():
        nc = [(n, rows) for n, rows in idx if rows[-1].get("type_desc") == "NONCLUSTERED"
              and not rows[-1].get("is_disabled") and not rows[-1].get("has_filter")]
        # duplicate / overlapping keys
        for i, (a, ra) in enumerate(nc):
            for b, rb in nc[i + 1:]:
                ka, kb = keys(ra[-1]), keys(rb[-1])
                if not ka or not kb:
                    continue
                short, long_ = (a, b) if len(ka) <= len(kb) else (b, a)
                ks, kl = (ka, kb) if short == a else (kb, ka)
                rs = ra if short == a else rb
                if kl[:len(ks)] != ks or rs[-1].get("is_unique") or rs[-1].get("is_primary_key"):
                    continue
                exact = ks == kl
                new_one = [n for n in (a, b) if (db, table, n) in created]
                status = "new" if new_one else "standing"
                t0 = min((created[(db, table, n)] for n in new_one), default=repo.start)
                drop = new_one[-1] if exact and new_one else short
                f = Finding(8, f"8:dup:{db}:{table}:{min(a, b)}:{max(a, b)}", f"{table}.{drop}",
                            f"{'Duplicate' if exact else 'Overlapping'} index on {table}: {short} ({', '.join(ks)}) "
                            f"{'repeats' if exact else 'is a left prefix of'} {long_} ({', '.join(kl)})",
                            "medium" if status == "new" else "low", status, t0, repo.end,
                            objects={table, f"{table}.{a}", f"{table}.{b}"})
                for n, rr in ((a, ra), (b, rb)):
                    r = rr[-1]
                    f.evidence.append(f"{n}: keys ({r.get('key_columns')}), {_n(reads(r))} reads, "
                                      f"{_n(r.get('user_updates') or 0)} writes since tracking began"
                                      + (f"; created {fmt(created[(db, table, n)])}" if (db, table, n) in created else ""))
                f.evidence.append("Every write to the table maintains both; the optimizer needs only one.")
                f.recommendation.append(f"DROP INDEX {drop} ON {table};  -- after checking its INCLUDE columns and "
                                        "that no query hints it by name")
                f.data = dict(db=db, table=table, indexes=[a, b], kind="duplicate")
                out.append(f)
        # write-only
        for n, rows in nc:
            r0, r1 = rows[0], rows[-1]
            if r1.get("is_unique") or r1.get("is_primary_key"):
                continue
            writes = (r1.get("user_updates") or 0) - (r0.get("user_updates") or 0 if (db, table, n) not in created else 0)
            if reads(r1) or writes < T2["unused_min_writes"]:
                continue
            is_new = (db, table, n) in created
            first = next((repo.snap_time[r["snapshot_id"]] for r in rows
                          if (r.get("user_updates") or 0) - (0 if is_new else (r0.get("user_updates") or 0))
                          >= T2["unused_min_writes"]), repo.end)
            f = Finding(8, f"8:unused:{db}:{table}:{n}", f"{table}.{n}",
                        f"Write-only index {table}.{n}: {_n(writes)} writes, 0 reads"
                        + (f" since it was created at {fmt(created[(db, table, n)])}" if is_new else " in this window"),
                        "medium" if is_new else "low", "new" if is_new else "standing",
                        created.get((db, table, n), first), repo.end, objects={table, f"{table}.{n}"})
            f.evidence.append(f"sys.dm_db_index_usage_stats: user_seeks/scans/lookups 0, user_updates "
                              f"{_n(r0.get('user_updates') or 0)} -> {_n(r1.get('user_updates') or 0)}.")
            f.evidence.append("Usage counters restart with SQL Server; judge an index over a full business cycle "
                              "(month-end, reports) before dropping it.")
            f.recommendation.append(f"If it stays unread: DROP INDEX {n} ON {table}; (script it out first).")
            f.data = dict(db=db, table=table, indexes=[n], kind="unused")
            out.append(f)
    out += _fragmentation(ctx)
    return out


def _fragmentation(ctx):
    from .rules import Finding
    repo = ctx.repo
    series = defaultdict(list)
    for r in repo.rows("index_frag"):
        series[(r["database_name"], f"{r['schema_name']}.{r['table_name']}", r.get("index_name") or f"index {r['index_id']}")].append(r)
    if not series:
        return []
    measured = sorted({r["snapshot_id"] for rows in series.values() for r in rows})
    out = []
    for (db, table, idx), rows in series.items():
        rows.sort(key=lambda r: r["snapshot_id"])
        bad = [r for r in rows if (r.get("avg_fragmentation_pct") or 0) >= T2["frag_pct"]
               and (r.get("page_count") or 0) >= T2["frag_pages"]]
        if not bad or bad[-1]["snapshot_id"] != rows[-1]["snapshot_id"]:
            continue
        first = bad[0]
        status = "standing" if first["snapshot_id"] == measured[0] else "new"
        r0, r1 = rows[0], rows[-1]
        f = Finding(8, f"8:frag:{db}:{table}:{idx}", f"{table}.{idx}",
                    f"Fragmented index {table}.{idx}: {r1['avg_fragmentation_pct']:.0f}% logical fragmentation "
                    f"over {_n(r1['page_count'])} pages",
                    "medium" if status == "new" else "low", status, repo.snap_time[first["snapshot_id"]], repo.end,
                    objects={table, f"{table}.{idx}"})
        f.evidence.append(f"dm_db_index_physical_stats (LIMITED): {r0['avg_fragmentation_pct']:.1f}% / {_n(r0['page_count'])} "
                          f"pages at {fmt(repo.snap_time[r0['snapshot_id']])} -> {r1['avg_fragmentation_pct']:.1f}% / "
                          f"{_n(r1['page_count'])} pages at {fmt(repo.snap_time[r1['snapshot_id']])}.")
        if r1["page_count"] >= 1.5 * r0["page_count"] and status == "new":
            f.evidence.append("Pages grew much faster than a sequential load would: page splits from inserts into the "
                              "middle of the index (random keys such as NEWID()).")
        f.recommendation.append(f"ALTER INDEX {idx} ON {table} REBUILD;  -- REORGANIZE is enough below ~30%")
        f.recommendation.append("For random GUID keys use NEWSEQUENTIALID() or a lower FILLFACTOR. Fragmentation "
                                "mostly costs large range scans from disk; it is rarely why a single query is slow.")
        f.data = dict(db=db, table=table, indexes=[idx], kind="fragmentation")
        out.append(f)
    return out


# =============================================================================== rule 10
def config_changes(repo):
    """[{scope, name, old, new, at}] between consecutive snapshots."""
    out = []

    def diff(table, keyf, valf, scope):
        prev = None
        for sid in repo.snap_ids:
            rows = repo.by_snapshot_cached(table).get(sid)
            if not rows:
                continue
            cur = {keyf(r): valf(r) for r in rows}
            if prev is not None:
                for k, v in cur.items():
                    if k in prev and str(prev[k]) != str(v):
                        out.append(dict(scope=scope, db=k[0], name=k[1], old=prev[k], new=v, at=repo.snap_time[sid]))
            prev = cur

    diff("server_config", lambda r: (None, r["name"]), lambda r: r.get("value_in_use"), "server")
    diff("db_scoped_config", lambda r: (r["database_name"], r["name"]), lambda r: r.get("value"), "database scoped")
    for col in DB_INFO_SETTINGS:
        diff("db_info", lambda r, c=col: (r["database_name"], c), lambda r, c=col: r.get(c), "database")
    return out


def config_findings(ctx):
    from .rules import Finding
    repo = ctx.repo
    out = []
    groups = defaultdict(list)
    for c in ctx.config_changes:
        groups[(c["scope"], c["db"], c["name"])].append(c)
    mem_mb = None
    info = repo.by_snapshot_cached("server_info")
    if info:
        r = info[max(info)][0]
        mem_mb = (r.get("physical_memory_kb") or 0) / 1024 or None
    for (scope, db, name), cs in groups.items():
        first, last = cs[0], cs[-1]
        sev = RISKY.get(name, "low")
        obj = f"config:{name}"
        title = f"{name} changed from {first['old']} to {last['new']}" + (f" in {db}" if db else "")
        if name == "max server memory (MB)" and mem_mb:
            title += f" (server has {mem_mb:,.0f} MB)"
        f = Finding(10, f"10:{scope}:{db}:{name}", obj, title, sev, "new", first["at"], last["at"], objects={obj})
        for c in cs:
            f.evidence.append(f"{scope} setting {name}: {c['old']} -> {c['new']}, first seen at {fmt(c['at'])}.")
        if name == "max server memory (MB)" and mem_mb:
            try:
                new = float(last["new"])
                f.evidence.append(f"The buffer pool and memory grants now share {new:,.0f} MB, "
                                  f"{100 * new / mem_mb:.0f}% of the machine's RAM.")
                if new < 0.5 * mem_mb:
                    f.severity = "high"
            except ValueError:
                pass
        if scope == "server":
            f.recommendation.append(f"To undo: EXEC sp_configure '{name}', {first['old']}; RECONFIGURE;")
        elif scope == "database scoped":
            f.recommendation.append(f"To undo: ALTER DATABASE SCOPED CONFIGURATION SET {name} = {first['old']};")
        else:
            f.recommendation.append(f"To undo, restore {name} = {first['old']} on {db} (ALTER DATABASE).")
        if name == "max server memory (MB)":
            f.recommendation.append("Typical setting: total RAM minus 10-20% (at least 4 GB) for the OS and other services.")
        f.recommendation.append("Find who changed it (default trace / audit) and record the intended value.")
        f.data = dict(name=name, scope=scope, db=db, old=first["old"], new=last["new"])
        out.append(f)
    out += _config_standing(ctx, mem_mb)
    return out


def _config_standing(ctx, mem_mb):
    """Long-standing settings worth a look: true at the first AND the last snapshot."""
    from .rules import Finding
    repo = ctx.repo
    cfg = repo.by_snapshot_cached("server_config")
    if not cfg:
        return []
    a = {r["name"]: r.get("value_in_use") for r in cfg[min(cfg)]}
    b = {r["name"]: r.get("value_in_use") for r in cfg[max(cfg)]}
    cpus = None
    info = repo.by_snapshot_cached("server_info")
    if info:
        cpus = info[max(info)][0].get("cpu_count")
    checks = [
        ("max server memory (MB)", lambda v: str(v) == "2147483647", "medium",
         "max server memory is not set: SQL Server can take memory the OS needs",
         "Set it to total RAM minus 10-20% (at least 4 GB) for the OS."),
        ("cost threshold for parallelism", lambda v: str(v) == "5", "low",
         "cost threshold for parallelism is still the default 5, so cheap queries go parallel",
         "Start around 50 and tune from Query Store CXPACKET/CXCONSUMER waits."),
        ("max degree of parallelism", lambda v: str(v) == "0" and (cpus or 0) > 8, "medium",
         f"max degree of parallelism is 0 (unlimited) on {cpus} CPUs",
         "Set MAXDOP to the cores per NUMA node, at most 8."),
    ]
    out = []
    for name, bad, sev, title, rec in checks:
        if name in a and name in b and bad(a[name]) and bad(b[name]):
            f = Finding(10, f"10:standing:{name}", f"config:{name}", title, sev, "standing", repo.start, repo.end,
                        objects={f"config:{name}"})
            f.evidence.append(f"sys.configurations value_in_use = {b[name]} for the whole window.")
            f.recommendation.append(rec)
            out.append(f)
    for db, r in ctx.db_info.items():
        if r.get("query_store_on") and r.get("qs_state") not in (None, "READ_WRITE"):
            f = Finding(10, f"10:standing:qs:{db}", f"config:qs_state", f"Query Store in {db} is {r.get('qs_state')}, "
                        "so it records nothing new", "high", "standing", repo.start, repo.end, objects={"config:qs_state"})
            f.evidence.append(f"readonly_reason = {r.get('qs_readonly_reason')}, size {r.get('qs_storage_mb')} of "
                              f"{r.get('qs_max_storage_mb')} MB.")
            f.recommendation.append("Raise MAX_STORAGE_SIZE_MB or clean up, then ALTER DATABASE ... SET QUERY_STORE "
                                    "(OPERATION_MODE = READ_WRITE).")
            out.append(f)
    return out


# =============================================================================== rule 11
def deploy_findings(ctx, prior):
    from .rules import Finding, _agg
    repo = ctx.repo
    by_obj = defaultdict(list)
    for c in ctx.object_changes:
        by_obj[(c["db"], c["object"])].append(c)
    for c in ctx.changes:                                    # index create/drop from the index list
        by_obj[(c["db"], c["table"])].append(dict(db=c["db"], object=c["table"], type="U",
                                                  kind=f"index {c['index']} {c['kind']}", at=c["at"], seen=c["at"],
                                                  index=c["index"], keys=c["keys"]))
    out = []
    for (db, obj), cs in by_obj.items():
        cs.sort(key=lambda c: c["at"])
        t0 = cs[0]["at"]
        typ = cs[0]["type"]
        kinds = []
        for c in cs:
            if c["kind"] not in kinds:
                kinds.append(c["kind"])
        if typ == "U" and kinds == ["altered"]:
            kinds = ["altered (columns, constraints or options)"]
        kinds = [k for k in kinds if not (k == "altered" and len(kinds) > 1)]   # an index change explains "altered"
        f = Finding(11, f"11:{db}:{obj}", obj, f"{obj} {'; '.join(kinds)} at {fmt(t0)}", "low", "new",
                    t0, cs[-1]["seen"], objects={obj} | {f"{obj}.{c['index']}" for c in cs if c.get("index")})
        for c in cs:
            f.evidence.append(f"{c['kind']}"
                              + (f" ({', '.join(c['keys'])})" if c.get("keys") else "")
                              + f": change time {fmt(c['at'])}, first seen in the snapshot at {fmt(c['seen'])}.")
        if typ in MODULE_TYPES and any(c["kind"] == "code changed" for c in cs):
            imp = _module_impact(ctx, db, obj, t0)
            if imp:
                before, after, extra, tops = imp
                f.evidence.append(f"Per call before vs after: reads {_n(before['reads'])} -> {_n(after['reads'])}, "
                                  f"ms {_n(before['ms'], 1)} -> {_n(after['ms'], 1)} ({_n(after['calls'])} calls after).")
                f.evidence.extend(tops)
                worse = (after["reads"] >= 3 * before["reads"] and after["reads"] - before["reads"] >= 1000) or \
                        (after["ms"] >= 3 * before["ms"] and after["ms"] - before["ms"] >= 5)
                if worse:
                    f.severity = "high" if extra >= 300 else "medium"
                    f.title = (f"Deploy regressed {obj}: code changed at {fmt(t0)}, "
                               f"{after['ms'] / max(before['ms'], 0.001):,.0f}x slower per call "
                               f"(about {_n(extra)} s extra per hour)")
                    f.recommendation.append("Roll back to the previous version, or compare the before/after plans above: "
                                            "a seek that became a scan usually means a predicate is no longer SARGable "
                                            "(a function or calculation on the column).")
                else:
                    f.recommendation.append("No measurable performance change from this deploy.")
            else:
                f.recommendation.append("Not enough executions yet to compare before and after.")
        f.data = dict(db=db, object=obj, kinds=kinds)
        out.append(f)
    # link each change to new findings on the same objects that start around or after it
    for f in out:
        lo = f.first_seen - dt.timedelta(minutes=T2["link_before_min"])
        for g in prior:
            if g.status == "new" and g.first_seen >= lo and (g.objects & f.objects):
                f.link(g)
                if f.severity == "low" and g.severity in ("high", "medium"):
                    f.severity = "medium"
        if f.related and not f.recommendation:
            f.recommendation.append("See the linked findings: they start with this change.")
    return out


def _module_impact(ctx, db, obj, t0):
    """Per-call cost of a module before and after its code changed, across statements (an
    ALTER gives every statement a new query_id, so per-query comparison can't see it)."""
    repo = ctx.repo
    qids = {qid for (d, qid), q in repo.queries.items()
            if d == db and q.get("object_name") and f"{q.get('schema_name')}.{q['object_name']}" == obj}
    if not qids:
        return None
    first_iv = {}
    for (d, pid), p in repo.plans.items():
        if d == db and p["query_id"] in qids:
            for s, a in repo.plan_intervals.get((d, pid), {}).items():
                if a["execs"]:
                    first_iv[p["query_id"]] = min(first_iv.get(p["query_id"], s), s)
    t_iv = max((s for (d, _), (s, e) in repo.intervals.items() if d == db and s <= t0 < e), default=t0)
    old = {q for q, s in first_iv.items() if s < t_iv}
    new = {q for q, s in first_iv.items() if s >= t_iv}

    def side(qset, keep):
        per_q, tops = {}, []
        for (d, pid), p in repo.plans.items():
            if d == db and p["query_id"] in qset:
                for s, a in repo.plan_intervals.get((d, pid), {}).items():
                    if a["execs"] and keep(s):
                        t = per_q.setdefault(p["query_id"], dict(execs=0, reads=0.0, dur=0.0, pid=pid))
                        t["execs"] += a["execs"]
                        t["reads"] += a["reads"]
                        t["dur"] += a["dur"]
        if not per_q:
            return None, []
        calls = max(t["execs"] for t in per_q.values())
        for qid, t in sorted(per_q.items(), key=lambda kv: -kv[1]["dur"])[:2]:
            p = repo.plans[(db, t["pid"])]
            tops.append(f"query {qid}, plan {t['pid']}: {p.get('scans') or 0} scan / {p.get('seeks') or 0} seek, "
                        f"{_n(t['reads'] / t['execs'])} reads per execution")
        return dict(calls=calls, reads=sum(t["reads"] for t in per_q.values()) / calls,
                    ms=sum(t["dur"] for t in per_q.values()) / calls), tops

    before, tb = side(old, lambda s: s < t_iv)
    after, ta = side(new, lambda s: True)
    if not before or not after or after["calls"] < 20:
        return None
    ends = [e for (d, _), (s, e) in repo.intervals.items() if d == db and s >= t_iv]
    hours = max(((max(ends) if ends else t0) - t_iv).total_seconds() / 3600, 1 / 12)
    extra = max(after["ms"] - before["ms"], 0) * after["calls"] / hours / 1000
    tops = [f"Before: {x}." for x in tb] + [f"After: {x}." for x in ta]
    return before, after, extra, tops
