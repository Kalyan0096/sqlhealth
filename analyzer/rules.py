"""M5 rules. Each rule reads the repository and returns Findings with the evidence behind them.

Principles (from the M4 data):
  * Compare per Query Store interval, never blended averages.
  * plan_shape_hash separates "the plan changed" from "same plan, cost exploded".
  * Cumulative DMVs are diffed between consecutive snapshots; a counter missing from the
    earlier snapshot counts as 0, and a counter that went down means a restart.
  * A finding is "new" when it was not true at the first snapshot in the window, and
    "standing" when it was already true then. Only new findings describe what changed.
"""
import datetime as dt
import math
import re
from collections import defaultdict
from dataclasses import dataclass, field

from .data import fmt

RULE_NAMES = {1: "Plan regression", 2: "Parameter sniffing", 3: "Stale statistics",
              4: "Missing index", 5: "Implicit conversion", 6: "Blocking", 7: "tempdb spill",
              8: "Index hygiene", 9: "Wait-stat shift", 10: "Configuration change",
              11: "Schema change / deploy"}

T = dict(
    baseline_days=7,          # history window used as the baseline for a plan change
    min_hist_execs=50,        # executions needed before a query has a baseline
    min_new_execs=20,         # executions needed before a new plan is judged
    ratio=3.0,                # "materially worse" = 3x ...
    reads_delta=1000,         # ... and at least this many more reads per execution, or
    ms_delta=5.0,             # ... at least this many more ms (duration or CPU) per execution
    cause_before_min=30,      # a schema/stats change this long before a plan change can explain it
    cause_after_min=5,        # ... or up to this long after the interval it appeared in
    blocking_min_wait_ms=5000,
    wait_min_ms_per_min=5000, # a wait category must add 5 s of waiting per minute ...
    wait_ratio=5.0,           # ... and be 5x its baseline p95
    wait_min_history=5,       # snapshot deltas needed before wait shifts are judged
)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Finding:
    rule_id: int
    key: str
    object: str
    title: str
    severity: str
    status: str                       # new | standing
    first_seen: dt.datetime
    last_seen: dt.datetime
    active: bool = True
    objects: set = field(default_factory=set)
    evidence: list = field(default_factory=list)
    recommendation: list = field(default_factory=list)
    related: list = field(default_factory=list)
    data: dict = field(default_factory=dict)

    @property
    def rule(self):
        return RULE_NAMES[self.rule_id]

    def link(self, other):
        if other.key not in self.related:
            self.related.append(other.key)
        if self.key not in other.related:
            other.related.append(self.key)


def analyze(repo):
    from . import rules2
    ctx = Ctx(repo)
    findings = []
    findings += stale_statistics(ctx)
    findings += missing_indexes(ctx)
    findings += rules2.implicit_conversions(ctx)
    findings += rules2.spills(ctx)
    findings += plan_regressions(ctx, findings)
    findings += blocking(ctx)
    findings += rules2.index_hygiene(ctx)
    findings += rules2.config_findings(ctx)
    findings += wait_shifts(ctx, findings)
    findings += rules2.deploy_findings(ctx, findings)
    findings = fold_covering_suggestions(findings)
    findings = drop_self_healing_stats(findings)
    link_same_query(findings)
    findings.sort(key=lambda f: (f.status != "new", SEVERITY_ORDER[f.severity], f.first_seen, f.rule_id))
    return findings


class Ctx:
    def __init__(self, repo):
        self.repo = repo
        from . import rules2
        self.changes = repo.schema_changes()
        self.object_changes = rules2.object_changes(repo)
        self.config_changes = rules2.config_changes(repo)
        self.object_names = rules2.object_names(repo)
        self.db_info = {}
        for r in repo.rows("db_info"):
            self.db_info[r["database_name"]] = r          # latest snapshot wins
        self.snap_index = {sid: i for i, sid in enumerate(repo.snap_ids)}

    def first_sid(self):
        return self.repo.snap_ids[0]

    def last_sid(self):
        return self.repo.snap_ids[-1]


def _n(v, d=0):
    if v is None:
        return "?"
    return f"{v:,.{d}f}"


def _x(a, b):
    if not a:
        return "new"
    r = b / a
    return f"{r:,.0f}x" if r >= 100 else f"{r:,.1f}x"


# =============================================================================== rule 3
def stale_threshold(rows):
    """SQL Server 2016+ auto-update threshold: min(500 + 20%, sqrt(1000 * rows))."""
    rows = max(rows or 0, 0)
    return min(500 + 0.2 * rows, math.sqrt(1000 * rows)) if rows else 500


def stale_statistics(ctx):
    repo = ctx.repo
    series = defaultdict(list)
    for r in repo.rows("stats_meta"):
        series[(r["database_name"], f"{r['schema_name']}.{r['table_name']}", r["stats_name"])].append(r)
    per_table = defaultdict(list)
    for (db, table, name), rows in series.items():
        rows.sort(key=lambda r: r["snapshot_id"])
        if rows[-1].get("last_updated") is None:
            continue                       # never built (empty at creation / columnstore): not "stale"
        first_stale = None
        for r in rows:
            n = r.get("table_rows") or r.get("rows_sysindexes") or 0
            if (r.get("modification_counter") or 0) >= stale_threshold(n) and n > 0:
                first_stale = r
                break
        if first_stale is None:
            continue
        last = rows[-1]
        per_table[(db, table)].append(dict(name=name, first=first_stale, last=last, firstrow=rows[0],
                                           still=(last.get("modification_counter") or 0) >=
                                           stale_threshold(last.get("table_rows") or 0)))
    out = []
    for (db, table), stats in per_table.items():
        first_sid = min(s["first"]["snapshot_id"] for s in stats)
        status = "standing" if first_sid == ctx.first_sid() else "new"
        frozen = [s for s in stats if s["last"].get("no_recompute")]
        auto_off = not (ctx.db_info.get(db) or {}).get("auto_update_stats", 1)
        stuck = bool(frozen) or auto_off
        if status == "new":
            sev = "high" if stuck else "medium"
        else:
            sev = "medium" if stuck else "low"
        lead = max(stats, key=lambda s: s["last"].get("modification_counter") or 0)
        rows0 = lead["firstrow"].get("table_rows") or 0
        rows1 = lead["last"].get("table_rows") or 0
        f = Finding(3, f"3:{db}:{table}", table,
                    f"{table}: {_n(lead['last'].get('modification_counter'))} changes "
                    f"since last update ({len(stats)} stats object{'s' if len(stats) > 1 else ''})"
                    + ("; automatic updates are off" if stuck else ""),
                    sev, status, repo.snap_time[first_sid], repo.end,
                    active=any(s["still"] for s in stats), objects={table})
        for s in sorted(stats, key=lambda s: s["name"]):
            l = s["last"]
            f.evidence.append(
                f"{s['name']}: last updated {str(l.get('last_updated'))[:16]}, modification_counter "
                f"{_n(s['firstrow'].get('modification_counter'))} -> {_n(l.get('modification_counter'))} "
                f"(threshold {_n(stale_threshold(l.get('table_rows')))} for {_n(l.get('table_rows'))} rows)"
                + (", NORECOMPUTE" if l.get("no_recompute") else ""))
        if rows1 != rows0:
            f.evidence.append(f"Table rows {_n(rows0)} -> {_n(rows1)} in the window.")
        if status == "new":
            f.evidence.append(f"Crossed the auto-update threshold at {fmt(repo.snap_time[first_sid])}.")
        if auto_off:
            f.evidence.append(f"AUTO_UPDATE_STATISTICS is OFF for {db}.")
        f.recommendation.append(f"UPDATE STATISTICS {table} WITH FULLSCAN;  -- or a large SAMPLE on big tables")
        if frozen:
            f.recommendation.append("Running UPDATE STATISTICS without NORECOMPUTE also clears the flag, so "
                                    f"automatic updates resume ({', '.join(s['name'] for s in frozen)}).")
        f.data = dict(db=db, table=table, stats=[s["name"] for s in stats], norecompute=bool(frozen),
                      auto_off=auto_off, first_sid=first_sid)
        out.append(f)
    return out


# =============================================================================== rule 4
def _cols(v):
    return [c.strip().strip("[]") for c in (v or "").split(",") if c.strip()]


def missing_indexes(ctx):
    repo = ctx.repo
    timeline = repo.index_timeline()
    seen = defaultdict(list)
    for r in repo.rows("missing_indexes"):
        k = (r["database_name"], f"{r['schema_name']}.{r['table_name']}", r.get("equality_columns"),
             r.get("inequality_columns"), r.get("included_columns"))
        seen[k].append(r)
    out = []
    for (db, table, eq, ineq, inc), rows in seen.items():
        rows.sort(key=lambda r: r["snapshot_id"])
        first, last = rows[0], rows[-1]
        eqc, inc_c, ineqc = _cols(eq), _cols(inc), _cols(ineq)
        lead = (eqc or ineqc or [None])[0]
        idx_now = timeline.get((db, table), {}).get(repo.last_collected("indexes", db), {})
        covered_by = [n for n, keys in idx_now.items() if keys and keys[0] == lead]
        dropped = [c for c in ctx.changes if c["db"] == db and c["table"] == table and c["kind"] == "dropped"
                   and c["keys"] and c["keys"][0] == lead]
        status = "standing" if first["snapshot_id"] == ctx.first_sid() else "new"
        t0, t1 = repo.snap_time[first["snapshot_id"]], repo.snap_time[last["snapshot_id"]]
        uses0 = (first.get("user_seeks") or 0) + (first.get("user_scans") or 0)
        uses1 = (last.get("user_seeks") or 0) + (last.get("user_scans") or 0)
        hours = max((t1 - t0).total_seconds() / 3600, 1 / 60)
        rate = (uses1 - uses0) / hours if status == "new" or len(rows) > 1 else 0
        impact = last.get("avg_user_impact") or 0
        covering = bool(covered_by)
        if covering:
            sev = "low"
        elif impact >= 50 and (rate >= 100 or uses1 >= 100):
            sev = "high" if status == "new" else "medium"
        else:
            sev = "low"
        cols = f"({', '.join(eqc + ineqc)})" + (f" INCLUDE ({', '.join(inc_c)})" if inc_c else "")
        title = (f"{'Covering index suggestion: ' if covering else ''}{table} {cols}, "
                 f"estimated impact {impact:.0f}%")
        if dropped:
            title += f"; index {dropped[-1]['index']} on {lead} was dropped at {fmt(dropped[-1]['at'])}"
        f = Finding(4, f"4:{db}:{table}:{eq}:{ineq}:{inc}", table, title, sev, status, t0, t1,
                    active=last["snapshot_id"] == ctx.last_sid(), objects={table})
        f.evidence.append(f"sys.dm_db_missing_index_* first seen {fmt(t0)}: {_n(uses1)} seeks/scans would have "
                          f"used it" + (f" ({_n(rate)}/hour in the window)" if rate else "")
                          + f", avg cost {_n(last.get('avg_total_user_cost'), 2)}.")
        for c in dropped:
            f.evidence.append(f"Schema change: {c['index']} ({', '.join(c['keys'])}) on {table} disappeared between "
                              f"snapshots, first missing at {fmt(c['at'])}.")
        if covering:
            f.evidence.append(f"An index already leads on {lead}: {', '.join(covered_by)}. The optimizer wants "
                              "the extra columns included, or chose not to use it.")
        name = dropped[-1]["index"] if dropped else f"IX_{table.split('.')[-1]}_{'_'.join(eqc + ineqc)}"
        if covering:
            f.recommendation.append(f"Check whether widening {covered_by[0]} with INCLUDE ({', '.join(inc_c)}) "
                                    "is worth the write cost; first look for a plan-choice problem (rule 2).")
        else:
            f.recommendation.append(f"CREATE INDEX {name} ON {table} {cols};"
                                    + ("  -- recreates the dropped index, with the suggested INCLUDE" if dropped else ""))
            f.recommendation.append("Test on a copy first; check write overhead on busy tables.")
        f.data = dict(db=db, table=table, lead=lead, covering=covering, dropped=[c["index"] for c in dropped],
                      impact=impact)
        out.append(f)
    return out


# =============================================================================== rules 1 + 2
def _agg(cells):
    a = dict(execs=0, reads=0.0, dur=0.0, cpu=0.0, tempdb=0.0, grant=0.0)
    for c in cells:
        for k in a:
            a[k] += c.get(k, 0)
    n = a["execs"] or 1
    return dict(execs=a["execs"], reads=a["reads"] / n, ms=a["dur"] / n, cpu=a["cpu"] / n,
                tempdb=a["tempdb"] / n, grant=a["grant"] / n)


def _worse(base, new):
    hits = []
    if new["reads"] >= T["ratio"] * base["reads"] and new["reads"] - base["reads"] >= T["reads_delta"]:
        hits.append("reads")
    if new["ms"] >= T["ratio"] * base["ms"] and new["ms"] - base["ms"] >= T["ms_delta"]:
        hits.append("duration")
    if new["cpu"] >= T["ratio"] * base["cpu"] and new["cpu"] - base["cpu"] >= T["ms_delta"]:
        hits.append("cpu")
    return hits


def _shape(p):
    s = f"{p.get('scans') or 0} scan / {p.get('seeks') or 0} seek"
    if p.get("key_lookups"):
        s += f" / {p['key_lookups']} lookup"
    if p.get("is_parallel_plan"):
        s += ", parallel"
    return s


def plan_regressions(ctx, prior):
    repo = ctx.repo
    by_query = defaultdict(list)
    for (db, pid), p in repo.plans.items():
        by_query[(db, p["query_id"])].append(pid)
    stale_by_table = {(f.data["db"], f.data["table"]): f for f in prior if f.rule_id == 3 and f.status == "new"}
    mi_by_table = defaultdict(list)
    for f in prior:
        if f.rule_id == 4:
            mi_by_table[(f.data["db"], f.data["table"])].append(f)
    iv_end = {(db, s): e for (db, _), (s, e) in repo.intervals.items()}
    window = dt.timedelta(days=T["baseline_days"])
    out = []
    for (db, qid), pids in by_query.items():
        q = repo.queries.get((db, qid)) or {}
        if q.get("is_internal"):
            continue
        series = {pid: repo.plan_intervals.get((db, pid), {}) for pid in pids}
        regressed = []
        for pid, cells in series.items():
            starts = sorted(s for s, a in cells.items() if a["execs"] > 0)
            if not starts:
                continue
            first = starts[0]
            hist = [(op, s, a) for op, oc in series.items() for s, a in oc.items()
                    if first - window <= s < first and a["execs"] > 0]
            if sum(a["execs"] for _, _, a in hist) < T["min_hist_execs"]:
                continue                                  # first plan of a query, or no baseline
            new = _agg(a for s, a in cells.items() if s >= first)
            if new["execs"] < T["min_new_execs"]:
                continue
            p = repo.plans[(db, pid)]
            same = [(op, s, a) for op, s, a in hist
                    if repo.plans[(db, op)].get("plan_shape_hash") == p.get("plan_shape_hash")]
            if same and sum(a["execs"] for _, _, a in same) >= T["min_hist_execs"]:
                kind, base, base_plans = "same_shape", _agg(a for _, _, a in same), sorted({op for op, _, _ in same})
            else:
                kind, base, base_plans = "new_shape", _agg(a for _, _, a in hist), sorted({op for op, _, _ in hist})
            hits = _worse(base, new)
            if hits:
                regressed.append(dict(pid=pid, first=first, kind=kind, base=base, new=new, hits=hits,
                                      base_plans=base_plans))
        # an existing plan whose reads per execution jumped (no recompile)
        for pid, cells in series.items():
            starts = sorted(s for s, a in cells.items() if a["execs"] > 0)
            for i in range(2, len(starts)):
                prev = _agg(cells[s] for s in starts[:i] if starts[i] - window <= s)
                cur = _agg(cells[s] for s in starts[i:])
                here = _agg([cells[starts[i]]])
                # The change point is the first interval that is itself slow: the average of it and
                # everything after can cross the threshold one or two healthy intervals early
                # (run 47302609469 dated TopNotes 09:10; its first slow interval was 09:20).
                if prev["execs"] >= T["min_hist_execs"] and cur["execs"] >= T["min_new_execs"] \
                        and cur["reads"] >= T["ratio"] * prev["reads"] \
                        and cur["reads"] - prev["reads"] >= T["reads_delta"] \
                        and here["reads"] >= T["ratio"] * prev["reads"] \
                        and here["reads"] - prev["reads"] >= T["reads_delta"]:
                    regressed.append(dict(pid=pid, first=starts[i], kind="same_plan", base=prev, new=cur,
                                          hits=["reads"], base_plans=[pid]))
                    break
        if not regressed:
            continue
        out.extend(_regression_findings(ctx, db, qid, q, series, regressed, stale_by_table, mi_by_table, iv_end))
    return out


def _regression_findings(ctx, db, qid, q, series, regressed, stale_by_table, mi_by_table, iv_end):
    repo = ctx.repo
    label = repo.query_label(db, qid)
    t0 = min(r["first"] for r in regressed)
    t0_end = iv_end.get((db, t0), t0 + dt.timedelta(minutes=15))
    window = dt.timedelta(days=T["baseline_days"])
    before = _agg(a for c in series.values() for s, a in c.items() if t0 - window <= s < t0)
    after_cells = [(s, a) for c in series.values() for s, a in c.items() if s >= t0]
    after = _agg(a for _, a in after_cells)
    last_end = max(iv_end.get((db, s), s) for s, _ in after_cells)
    hours = max((last_end - t0).total_seconds() / 3600, 1 / 12)
    extra_s_per_hour = max(after["ms"] - before["ms"], 0) * after["execs"] / hours / 1000
    sev = "high" if extra_s_per_hour >= 300 else "medium" if extra_s_per_hour >= 30 else "low"

    plans = [repo.plans[(db, r["pid"])] for r in regressed]
    tables = set()
    for pid in series:
        tables |= repo.plans[(db, pid)]["tables"]
    lo, hi = t0 - dt.timedelta(minutes=T["cause_before_min"]), t0_end + dt.timedelta(minutes=T["cause_after_min"])
    dropped = [c for c in ctx.changes if c["db"] == db and c["table"] in tables and c["kind"] == "dropped"
               and lo <= c["at"] <= hi]
    stale = [f for (d, t), f in stale_by_table.items() if d == db and t in tables and lo <= f.first_seen <= hi]
    deploys = [c for c in ctx.object_changes if c["db"] == db and c["object"] == label
               and c["kind"] == "code changed" and lo <= c["at"] <= hi]
    causes = []
    if deploys:
        causes.append("deploy")
    if dropped:
        causes.append("index_dropped")
    if stale:
        causes.append("stale_stats")
    parameterized = any(p.get("parameter_names") for p in plans) or (q.get("query_text") or "").startswith("(@")
    if not causes and parameterized and any(r["kind"] == "new_shape" for r in regressed):
        causes.append("parameter_sensitive")

    worst = max(regressed, key=lambda r: r["new"]["ms"] * r["new"]["execs"])
    what = {"same_shape": "same plan shape, cost exploded", "new_shape": "new plan shape",
            "same_plan": "same plan, more reads"}[worst["kind"]]
    first_r = min(regressed, key=lambda r: r["first"])
    onset = series[first_r["pid"]][first_r["first"]].get("first_exec") if first_r["kind"] != "same_plan" else None
    # A new plan's first execution is exact; a slowdown on an existing plan is only known to
    # within its Query Store interval.
    when = (f"since {fmt(onset)}" if onset else
            f"since the {fmt(t0)}-{fmt(t0_end)[-5:]} Query Store interval")
    f = Finding(1, f"1:{db}:{qid}", label,
                f"{label} {_x(before['ms'], after['ms'])} slower per call {when} "
                f"({what}), about {_n(extra_s_per_hour)} s of extra elapsed time per hour",
                sev, "new", t0, last_end, active=True, objects={label} | tables)
    f.evidence.append(f"Whole query, before vs after {fmt(t0)}: reads/exec {_n(before['reads'])} -> {_n(after['reads'])}, "
                      f"ms/exec {_n(before['ms'], 1)} -> {_n(after['ms'], 1)}, {_n(after['execs'])} executions after.")
    for r in sorted(regressed, key=lambda r: r["pid"]):
        p = repo.plans[(db, r["pid"])]
        bp = repo.plans[(db, r["base_plans"][0])]
        kind = {"same_shape": f"same shape as plan {', '.join(map(str, r['base_plans']))}",
                "new_shape": f"new shape: {_shape(p)}; before: {_shape(bp)}",
                "same_plan": "existing plan"}[r["kind"]]
        f.evidence.append(
            f"Plan {r['pid']} ({kind}). First ran in the {fmt(r['first'])} interval: reads/exec "
            f"{_n(r['base']['reads'])} -> {_n(r['new']['reads'])} ({_x(r['base']['reads'], r['new']['reads'])}), "
            f"ms/exec {_n(r['base']['ms'], 1)} -> {_n(r['new']['ms'], 1)}, {_n(r['new']['execs'])} execs; "
            f"worse on {', '.join(r['hits'])}.")
        if r["kind"] == "same_shape":
            f.evidence.append("Same operators as the healthy plan but far more work per call: the estimates no "
                              "longer match the data (the stale-statistics signature).")
    for c in deploys:
        f.evidence.append(f"Cause: the code of {label} changed at {fmt(c['at'])} (definition hash differs).")
    for c in dropped:
        f.evidence.append(f"Cause: index {c['index']} ({', '.join(c['keys'])}) on {c['table']} disappeared at {fmt(c['at'])}.")
    for s in stale:
        f.evidence.append(f"Cause: statistics on {s.data['table']} went stale at {fmt(s.first_seen)}.")
        f.link(s)
    for c in dropped:
        for mi in mi_by_table.get((db, c["table"]), []):
            if c["index"] in mi.data["dropped"]:
                f.link(mi)
    good = sorted({pid for r in regressed for pid in r["base_plans"]} - {r["pid"] for r in regressed})
    if "index_dropped" in causes:
        f.recommendation.append(f"Recreate the dropped index (see the Missing index finding on "
                                f"{', '.join(sorted({c['table'] for c in dropped}))}).")
    if "stale_stats" in causes:
        f.recommendation.append(f"Update statistics on {', '.join(sorted({s.data['table'] for s in stale}))} "
                                "(see the Stale statistics finding).")
    if good and worst["kind"] != "same_shape":
        f.recommendation.append(f"Stopgap: force the previous plan with EXEC sp_query_store_force_plan "
                                f"@query_id = {qid}, @plan_id = {good[0]}; remove the force once the cause is fixed.")
    if "parameter_sensitive" in causes:
        f.recommendation.append("See the Parameter sniffing finding for the lasting fix.")
    if "deploy" in causes:
        f.recommendation.append("See the Schema change / deploy finding: compare the old and new code.")
    if not causes and good:
        f.recommendation.append(f"Compare plan {good[0]} with plan {worst['pid']} in Query Store "
                                "(Regressed Queries report) to see what changed.")
    elif not causes:
        f.recommendation.append(f"Same plan {worst['pid']}, more work per call: check whether the parameters or "
                                "data volume changed, and see the related findings for a cause.")
    f.data = dict(db=db, query_id=qid, causes=causes, plans=[r["pid"] for r in regressed], good_plans=good,
                  extra_s_per_hour=extra_s_per_hour, tables=sorted(tables))
    out = [f]
    for s in stale:
        s.evidence.append(f"Impact: {label} regressed from {fmt(t0)} ({_x(before['ms'], after['ms'])} slower per call).")

    if "parameter_sensitive" in causes:
        p = repo.plans[(db, worst["pid"])]
        g = repo.plans[(db, good[0])] if good else {}
        compat = (ctx.db_info.get(db) or {}).get("compatibility_level")
        f2 = Finding(2, f"2:{db}:{qid}", label,
                     f"{label} now runs a plan compiled for an atypical "
                     f"{p.get('parameter_names') or 'parameter'} value",
                     "high" if sev == "high" else "medium", "new", t0, last_end, objects={label} | tables)
        f2.evidence.append(f"Plan {worst['pid']} compiled at {str(p.get('initial_compile_time'))[:19]} "
                           f"({_shape(p)}) replaced plan {good[0] if good else '?'} ({_shape(g)}).")
        f2.evidence.append(f"No index, statistics or configuration change on {', '.join(sorted(tables))} "
                           "around that time, so the data and schema did not force the new plan.")
        still = [n for t in tables for n in repo.index_timeline().get((db, t), {}).get(repo.last_collected("indexes", db), {})
                 if any(n in (op or "") for op in [g.get("operators")])]
        if still:
            f2.evidence.append(f"The index the old plan used is still there ({', '.join(sorted(set(still)))}).")
        f2.evidence.append(f"The same query ran {_n(before['reads'])} reads/call on the old plan and "
                           f"{_n(worst['new']['reads'])} on the new one, for the same workload.")
        if good:
            f2.recommendation.append(f"Now: EXEC sp_query_store_force_plan @query_id = {qid}, @plan_id = {good[0]};")
        f2.recommendation.append("Lasting fix, pick one: OPTIMIZE FOR (@param UNKNOWN) or a typical value; "
                                 "OPTION (RECOMPILE) if the call rate is low; or split the rare large values "
                                 "into their own procedure.")
        if compat and compat < 160:
            f2.recommendation.append(f"Database compatibility is {compat}; level 160 (SQL Server 2022) enables "
                                     "Parameter Sensitive Plan optimization, which keeps several plans per query.")
        f2.data = dict(db=db, query_id=qid, tables=sorted(tables), plan=worst["pid"], good_plans=good)
        f2.link(f)
        out.append(f2)
    return out


# =============================================================================== rule 6
def blocking(ctx):
    repo = ctx.repo
    snaps = repo.by_snapshot("blocking")
    episodes, all_episodes = {}, []
    for sid in repo.snap_ids:
        rows = snaps.get(sid) or []
        if not rows:
            continue
        by_sid = {r["session_id"]: r for r in rows}
        blocked = [r for r in rows if (r.get("blocking_session_id") or 0) > 0]
        if not blocked or max(r.get("wait_time_ms") or 0 for r in blocked) < T["blocking_min_wait_ms"]:
            continue
        heads = [r for r in rows if r.get("is_blocker") and
                 ((r.get("blocking_session_id") or 0) == 0 or r["blocking_session_id"] not in by_sid)]
        for h in heads:
            chain, todo = set(), [h["session_id"]]
            while todo:
                s = todo.pop()
                for r in blocked:
                    if r["blocking_session_id"] == s and r["session_id"] not in chain:
                        chain.add(r["session_id"])
                        todo.append(r["session_id"])
            members = [by_sid[s] for s in chain]
            ep = episodes.get(h["session_id"])
            if ep and ctx.snap_index[sid] - ctx.snap_index[ep["sids"][-1]] <= 2:
                ep["sids"].append(sid)
            else:
                ep = episodes[h["session_id"]] = dict(head=h["session_id"], sids=[sid], heads=[], members=[])
                all_episodes.append(ep)
            ep["heads"].append(h)
            ep["members"].extend(members)
    out = []
    for ep in all_episodes:
        t0, t1 = repo.snap_time[ep["sids"][0]], repo.snap_time[ep["sids"][-1]]
        h = ep["heads"][-1]
        max_wait = max(r.get("wait_time_ms") or 0 for r in ep["members"])
        sessions = {r["session_id"] for r in ep["members"]}
        waits = sorted({r.get("wait_type") for r in ep["members"] if r.get("wait_type")})
        objs = sorted({r.get("object_name") for r in ep["members"] if r.get("object_name")})
        status = "standing" if ep["sids"][0] == ctx.first_sid() else "new"
        sev = "high" if max_wait >= 30000 or len(sessions) >= 5 else "medium"
        idle = (h.get("session_status") == "sleeping" or h.get("wait_type") == "WAITFOR") \
            and (h.get("open_transaction_count") or 0) > 0
        f = Finding(6, f"6:{h['session_id']}:{fmt(t0)}", f"session {h['session_id']}",
                    f"Session {h['session_id']} blocked {len(sessions)} sessions for up to "
                    f"{max_wait / 1000:,.0f} s" + (" while holding an open transaction" if idle else ""),
                    sev, status, t0, t1, active=ep["sids"][-1] == ctx.last_sid(),
                    objects=set(objs) | {f"wait:Lock"})
        f.evidence.append(f"Seen in {len(ep['sids'])} snapshots from {fmt(t0)} to {fmt(t1)}; the longest wait "
                          f"means it started about {fmt(t1 - dt.timedelta(milliseconds=max_wait))}.")
        f.evidence.append(f"Head blocker {h['session_id']}: status {h.get('session_status')}, "
                          f"{h.get('open_transaction_count') or 0} open transaction(s), command {h.get('command') or '-'}, "
                          f"wait {h.get('wait_type') or '-'}, program '{h.get('program_name') or '?'}', "
                          f"current statement: {' '.join((h.get('statement_text') or '?').split())[:120]}")
        res = sorted({(r.get('wait_resource') or '').strip() for r in ep['members']})[0] or '?'
        locked = None
        m = re.match(r"OBJECT:\s*\d+:(\d+):", res)
        if m:
            locked = ctx.object_names.get(int(m.group(1)))
        if locked:
            f.objects.add(locked)
            f.title += f" on {locked}"
        if waits:   # after the head blocker's part, so it reads as the victims' wait, not the blocker's
            f.title += f"; the blocked sessions waited on {', '.join(waits)}"
        f.evidence.append(f"Blocked work: {', '.join(objs) or 'ad hoc statements'}; waiting on {res}"
                          + (f" = {locked}" if locked else "") + ".")
        qs = defaultdict(float)
        lo, hi = t0 - dt.timedelta(minutes=5), t1 + dt.timedelta(milliseconds=max_wait, minutes=5)
        for (db, pid, start, cat), ms in repo.qs_waits.items():
            if cat == "Lock" and lo <= start <= hi and (db, pid) in repo.plans and ms >= 1000:
                qs[repo.query_label(db, repo.plans[(db, pid)]["query_id"])] += ms
        top = sorted(qs.items(), key=lambda x: -x[1])[:3]
        if top:
            f.evidence.append("Query Store Lock waits in those intervals: "
                              + "; ".join(f"{k} {v / 1000:,.0f} s" for k, v in top))
        if idle:
            how = "waited (WAITFOR)" if h.get("wait_type") == "WAITFOR" else "sat idle"
            f.recommendation.append(f"The head session {how} inside an open transaction. Find the caller "
                                    f"('{h.get('program_name') or '?'}') and make it commit or roll back before "
                                    "waiting on anything (user input, sleeps, remote calls).")
        f.recommendation.append("Keep transactions short and avoid table-level lock hints (TABLOCKX) on hot tables.")
        rcsi = {d: (i or {}).get("rcsi_on") for d, i in ctx.db_info.items()}
        if any(w.startswith(("LCK_M_S", "LCK_M_IS")) for w in waits) and not all(rcsi.values() or [0]):
            f.recommendation.append("Readers are waiting on writers and READ_COMMITTED_SNAPSHOT is off; turning it "
                                    "on stops reads from blocking behind writes (test tempdb load first).")
        f.data = dict(head=h["session_id"], sessions=sorted(sessions), max_wait_ms=max_wait, waits=waits)
        out.append(f)
    return out


# =============================================================================== rule 9
BENIGN_PREFIX = ("SLEEP_", "XE_", "BROKER_", "QDS_", "PWAIT_", "SQLTRACE_", "WAIT_XTP_", "HADR_FILESTREAM",
                 "FT_", "CLR_", "SP_SERVER_DIAGNOSTICS", "PREEMPTIVE_XE", "PARALLEL_REDO", "DBMIRROR",
                 "WAIT_FOR_RESULTS", "SOS_WORK_DISPATCHER")
BENIGN = {"WAITFOR", "LAZYWRITER_SLEEP", "LOGMGR_QUEUE", "CHECKPOINT_QUEUE", "REQUEST_FOR_DEADLOCK_SEARCH",
          "DIRTY_PAGE_POLL", "DISPATCHER_QUEUE_SEMAPHORE", "ONDEMAND_TASK_QUEUE", "KSOURCE_WAKEUP",
          "RESOURCE_QUEUE", "SERVER_IDLE_CHECK", "CHKPT", "SNI_HTTP_ACCEPT", "MEMORY_ALLOCATION_EXT",
          "HADR_WORK_QUEUE", "HADR_TIMER_TASK", "HADR_CLUSAPI_CALL", "HADR_NOTIFICATION_DEQUEUE",
          "HADR_LOGCAPTURE_WAIT", "PVS_PREALLOCATE", "UCS_SESSION_REGISTRATION", "VDI_CLIENT_OTHER",
          "SOS_WORKER_MIGRATION", "LOGMGR_RESERVE_APPEND"}

CATEGORIES = [("LCK_M_", "Lock"), ("CXPACKET", "Parallelism"), ("CXCONSUMER", "Parallelism"),
              ("CXSYNC_", "Parallelism"), ("SOS_SCHEDULER_YIELD", "CPU"), ("THREADPOOL", "Worker threads"),
              ("PAGEIOLATCH_", "Buffer IO"), ("PAGELATCH_", "Buffer latch"), ("LATCH_", "Latch"),
              ("WRITELOG", "Transaction log IO"), ("LOGBUFFER", "Transaction log IO"),
              ("RESOURCE_SEMAPHORE", "Memory grant"), ("CMEMTHREAD", "Memory"),
              ("ASYNC_NETWORK_IO", "Network / client"), ("IO_COMPLETION", "Other IO"),
              ("ASYNC_IO_COMPLETION", "Other IO"), ("BACKUP", "Backup"), ("HADR_", "Availability groups")]


# Which other findings can explain a shift in each wait category (besides plan regressions).
CAUSES_BY_CATEGORY = {
    "Parallelism": {5, 7, 11}, "CPU": {5, 7, 10, 11}, "Latch": {5, 7, 11}, "Buffer latch": {5, 7, 8},
    "Buffer IO": {5, 7, 8, 10, 11}, "Other IO": {7, 8, 10}, "Memory grant": {7, 10}, "Memory": {7, 10},
    "Transaction log IO": {8, 11}, "Other": {5, 7, 8, 10, 11},
}


def wait_category(w):
    if w in BENIGN or w.startswith(BENIGN_PREFIX):
        return None
    for prefix, cat in CATEGORIES:
        if w.startswith(prefix):
            return cat
    return "Other"


def wait_shifts(ctx, prior):
    repo = ctx.repo
    snaps = repo.by_snapshot("wait_stats")
    ids = [s for s in repo.snap_ids if s in snaps]
    deltas = []                       # (sid, minutes, {category: ms}, {wait_type: ms})
    for a, b in zip(ids, ids[1:]):
        prev = {r["wait_type"]: r["wait_time_ms"] or 0 for r in snaps[a]}
        mins = max((repo.snap_time[b] - repo.snap_time[a]).total_seconds() / 60, 0.1)
        cats, types = defaultdict(float), defaultdict(float)
        for r in snaps[b]:
            cat = wait_category(r["wait_type"])
            if not cat:
                continue
            d = (r["wait_time_ms"] or 0) - prev.get(r["wait_type"], 0)
            if d < 0:
                d = r["wait_time_ms"] or 0          # counters reset (restart or DBCC SQLPERF CLEAR)
            cats[cat] += d / mins
            types[r["wait_type"]] += d / mins
        deltas.append((b, mins, cats, types))
    firing = defaultdict(list)
    for i, (sid, mins, cats, types) in enumerate(deltas):
        if i < T["wait_min_history"]:
            continue
        for cat, rate in cats.items():
            # the baseline is the healthy history only: intervals already flagged don't raise it
            flagged = {h[0] for h in firing[cat]}
            hist = sorted(d[2].get(cat, 0) for j, d in enumerate(deltas[:i]) if j not in flagged)
            if len(hist) < T["wait_min_history"]:
                continue
            p95 = hist[min(len(hist) - 1, int(0.95 * len(hist)))]
            if rate >= T["wait_min_ms_per_min"] and rate >= T["wait_ratio"] * (p95 + 200):
                firing[cat].append((i, sid, rate, p95, types))
    out = []
    regressions = [f for f in prior if f.rule_id == 1]
    for cat, hits in firing.items():
        if not hits:
            continue
        groups, cur = [], []
        for h in hits:
            if cur and h[0] - cur[-1][0] > 3:      # up to 2 quiet snapshots inside one episode
                groups.append(cur)
                cur = []
            cur.append(h)
        groups.append(cur)
        for g in groups:
            t0 = repo.snap_time[g[0][1]]
            t1 = repo.snap_time[g[-1][1]]
            peak = max(h[2] for h in g)
            base = g[0][3]
            tops = defaultdict(float)
            for h in g:
                for w, v in h[4].items():
                    if wait_category(w) == cat:
                        tops[w] += v
            top = [w for w, v in sorted(tops.items(), key=lambda x: -x[1]) if v > 0][:3]
            status = "new"
            sev = "high" if peak >= 60000 else "medium" if peak >= 15000 else "low"
            f = Finding(9, f"9:{cat}:{fmt(t0)}", f"wait:{cat}",
                        f"{cat} waits rose to {peak / 1000:,.0f} s per minute "
                        f"(baseline p95 {base / 1000:,.1f} s/min), mostly {', '.join(top)}",
                        sev, status, t0, t1, active=g[-1][1] == ctx.last_sid(), objects={f"wait:{cat}"})
            f.evidence.append(f"Server wait counters diffed between snapshots: {len(g)} interval(s) above "
                              f"{T['wait_ratio']:.0f}x baseline from {fmt(t0)} to {fmt(t1)}; total "
                              f"{sum(h[2] * deltas[h[0]][1] for h in g) / 1000:,.0f} s of extra waiting.")
            out.append(f)
            if cat != "Lock":
                lo, hi = t0 - dt.timedelta(minutes=15), t1 + dt.timedelta(minutes=5)
                linked = [r for r in regressions if lo <= r.first_seen <= hi and any(
                    (repo.plans[(r.data["db"], pid)].get("scans") or 0) > 0
                    or repo.plans[(r.data["db"], pid)].get("is_parallel_plan") for pid in r.data["plans"])]
                causes = CAUSES_BY_CATEGORY.get(cat, set())
                linked += [g for g in prior if g.rule_id in causes and g.status == "new"
                           and lo <= g.first_seen <= hi and g not in linked]
                for r in linked:
                    f.link(r)
                if linked:
                    f.evidence.append("Starts with: " + "; ".join(
                        f"{r.rule} on {r.object}" for r in sorted(linked, key=lambda r: r.first_seen)))
                    f.recommendation.append("Fix the linked findings first; this shift should follow.")
                else:
                    f.recommendation.append(f"Look at the top {cat} waiters in Query Store wait stats for "
                                            "this window.")
    # Lock shifts are explained by blocking episodes in the same window
    blocks = [f for f in prior if f.rule_id == 6]
    for f in out:
        if f.object != "wait:Lock":
            continue
        for b in blocks:
            span = dt.timedelta(milliseconds=b.data["max_wait_ms"], minutes=5)
            if b.first_seen - dt.timedelta(minutes=5) <= f.first_seen <= b.last_seen + span:
                f.link(b)
                f.evidence.append(f"Matches blocking by session {b.data['head']} ({fmt(b.first_seen)}): "
                                  "lock waits are counted when each blocked request finally gets its lock.")
        if not f.related:
            f.recommendation.append("No blocking chain was captured; check for short, frequent lock waits "
                                    "(hot rows, escalation) in Query Store wait stats.")
        else:
            f.recommendation.append("See the linked Blocking finding.")
    return out


# =============================================================================== post-pass
def fold_covering_suggestions(findings):
    """A covering-index suggestion that appears only because a query switched to a scan plan
    (parameter sniffing) is a symptom, not a separate problem: fold it into rule 2."""
    sniff = [f for f in findings if f.rule_id == 2]
    keep = []
    for f in findings:
        if f.rule_id == 4 and f.data.get("covering") and f.status == "new":
            owner = next((s for s in sniff if f.data["table"] in s.data["tables"]), None)
            if owner:
                owner.evidence.append(f"Symptom: the optimizer now asks for a covering index on {f.data['table']} "
                                      f"({f.title.split(': ', 1)[1]}), though an index on {f.data['lead']} exists.")
                continue
        keep.append(f)
    return keep


def drop_self_healing_stats(findings):
    """Stale statistics that SQL Server will refresh by itself (auto-update on, no NORECOMPUTE)
    and that no regression points at are not worth a finding: they fix themselves on next use."""
    keep = []
    for f in findings:
        if f.rule_id == 3 and not f.data.get("norecompute") and not f.data.get("auto_off") and not f.related:
            continue
        keep.append(f)
    return keep


def link_same_query(findings):
    """Findings about the same query (e.g. a spill and the regression it causes) are one story."""
    by_q = defaultdict(list)
    for f in findings:
        if "query_id" in f.data and "db" in f.data:
            by_q[(f.data["db"], f.data["query_id"])].append(f)
    for fs in by_q.values():
        for a in fs:
            for b in fs:
                if a is not b:
                    a.link(b)
