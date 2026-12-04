"""Gate 2 scoring for lab runs: do the rules find exactly the faults that were injected?

    python -m analyzer.score results/<run_id>/repository.sqlite [more repositories...]

Uses lab_fault_log (ground truth exported by sa at the end of the run). Three checks:
  1. Recall: every (fault, expected rule) pair has a matching NEW finding on the right object.
  2. Precision: every other NEW finding is linked to a matched one (a symptom of the same fault).
     Anything unlinked is a false positive.
  3. Quiet baseline: analysing the same repository cut off just before the first injection
     gives zero NEW findings.
Exit code 0 when all three hold for every repository.
"""
import datetime as dt
import sqlite3
import sys

from . import analyze_path
from .data import fmt, ts

# Fault -> {rule_id: objects a correct finding must name}. Mirrors lab/README.md.
EXPECTED = {
    "f1_missing_index": {4: {"Sales.Orders"}, 1: {"Lab.usp_SalesOrdersByCustomer"}},
    "f2_param_sniffing": {2: {"Lab.usp_GetOrdersByCustomer"}, 1: {"Lab.usp_GetOrdersByCustomer"}},
    "f3_stale_stats": {3: {"Lab.Events"}},
    "f4_blocking": {6: {"Lab.usp_GetOrdersByCustomer", "Lab.usp_TouchOrder", "Lab.OrdersSkew"},
                    9: {"wait:Lock"}},
}
EARLY = dt.timedelta(minutes=10)    # Query Store intervals start before the fault inside them


def injections(path):
    db = sqlite3.connect(path)
    try:
        return {f: ts(t) for f, a, t in db.execute("SELECT fault, action, at_utc FROM lab_fault_log") if a == "inject"}
    except sqlite3.Error:
        return {}


def score(path, out=print):
    inj = injections(path)
    if not inj:
        out(f"{path}: no lab_fault_log rows; not a lab repository.")
        return False
    repo, findings = analyze_path(path)
    num = {f.key: i + 1 for i, f in enumerate(findings)}
    new = [f for f in findings if f.status == "new"]
    out(f"Gate 2 score: {path}")
    out(f"Window {fmt(repo.start)} to {fmt(repo.end)}, {len(new)} new findings, "
        f"{len(findings) - len(new)} standing (standing ones are not scored).")
    out("")
    out(f"  {'fault':20} {'injected':17} {'rule':24} {'result':8} finding")
    matched, ok = set(), True
    for fault, rules in EXPECTED.items():
        at = inj.get(fault)
        for rule_id, objects in rules.items():
            hit = next((f for f in new if f.rule_id == rule_id and f.objects & objects
                        and at and f.first_seen >= at - EARLY), None) if at else None
            label = f"{rule_id} {hit.rule if hit else ''}".strip()
            if hit:
                matched.add(hit.key)
                out(f"  {fault:20} {fmt(at):17} {label:24} {'HIT':8} #{num[hit.key]} {hit.title[:70]}")
            else:
                ok = False
                from .rules import RULE_NAMES
                out(f"  {fault:20} {fmt(at) if at else 'not injected':17} {rule_id} {RULE_NAMES[rule_id]:22} MISS")
    out("")
    fp = []
    for f in new:
        if f.key in matched:
            continue
        via = [k for k in f.related if k in matched]
        if via:
            out(f"  explained  #{num[f.key]} rule {f.rule_id} {f.title[:70]}  (linked to "
                + ", ".join(f"#{num[k]}" for k in via) + ")")
        else:
            fp.append(f)
            out(f"  FALSE POS  #{num[f.key]} rule {f.rule_id} {f.title[:80]}")
    if fp:
        ok = False
    # Time to detect: replay the repository minute by minute after the first injection.
    first_inj = min(inj.values())
    pending = {(fault, r): objs for fault, rules in EXPECTED.items() for r, objs in rules.items() if fault in inj}
    latency = {}
    t = first_inj
    while pending and repo.end and t <= repo.end:
        t += dt.timedelta(minutes=1)
        _, fs = analyze_path(path, until=t)
        for (fault, r), objs in list(pending.items()):
            if any(f.status == "new" and f.rule_id == r and f.objects & objs for f in fs):
                latency[(fault, r)] = t - inj[fault]
                del pending[(fault, r)]
    out("")
    out("  Time to detect (data cut off minute by minute after injection):")
    for (fault, r) in sorted(latency, key=lambda k: latency[k]):
        out(f"    {fault:20} rule {r}: {int(latency[(fault, r)].total_seconds() // 60)} min")
    for fault, r in pending:
        out(f"    {fault:20} rule {r}: not detected before {fmt(repo.end)}")

    cut = min(inj.values()) - dt.timedelta(seconds=1)
    base_repo, base = analyze_path(path, until=cut)
    base_new = [f for f in base if f.status == "new"]
    out("")
    out(f"  Baseline only (cut off at {cut:%Y-%m-%d %H:%M:%S}, {len(base_repo.snap_ids)} snapshots): "
        f"{len(base_new)} new findings" + ("" if not base_new else ": " + "; ".join(f.title[:60] for f in base_new)))
    if base_new:
        ok = False
    hits = len(matched)
    total = sum(len(r) for r in EXPECTED.values())
    out("")
    out(f"  Recall {hits}/{total}, false positives {len(fp)}, baseline new findings {len(base_new)}: "
        f"{'PASS' if ok else 'FAIL'}")
    return ok


def main(argv):
    results = []
    for i, p in enumerate(argv):
        if i:
            print("\n" + "-" * 100 + "\n")
        results.append(score(p))
    print("\nGATE 2: " + ("PASS" if results and all(results) else "FAIL"))
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
