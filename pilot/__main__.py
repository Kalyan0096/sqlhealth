"""Pilot kit: one command for each step of a pilot on a customer's non-production SQL Server.

    python -m pilot check                 # egress self-test + permission probe (needs the login)
    python -m pilot collect [--days 7]    # snapshot every 60 s until --days, --max-mb or `pilot stop`
    python -m pilot status                # size, coverage, MB/day projection, failed queries
    python -m pilot stop                  # ask a running collector to stop after its current snapshot
    python -m pilot report [--hours 24]   # findings + review sheet + trust pack, zipped
    python -m pilot score review.csv      # totals from the DBA's filled-in review sheet

Everything lives in one folder, pilot_data/ (or SHI_PILOT_DIR): settings in pilot.env, the
repository, the collector log, reports. The password is asked for when needed and never
written to disk (or set SHI_PASSWORD in the environment). Works the same on Windows, macOS
and Linux; only Python 3.9+ and pymssql are needed.
"""
import argparse
import csv
import datetime as dt
import getpass
import os
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("SHI_PILOT_DIR", ROOT / "pilot_data")).resolve()
ENV_FILE = DATA / "pilot.env"
REPO = DATA / "repository.sqlite"
STOP = DATA / "STOP"
LOG = DATA / "collector.log"
SETTINGS = ("SHI_SERVER", "SHI_PORT", "SHI_USER", "SHI_DATABASES", "SHI_META_EVERY_MIN")
DEFAULTS = dict(SHI_PORT="1433", SHI_USER="shi_collector", SHI_META_EVERY_MIN="5")
REVIEW_COLUMNS = ["finding", "rule", "severity", "status", "first_seen_utc", "title",
                  "real_problem (yes/no/unsure)", "already_known (yes/no)",
                  "minutes_to_confirm", "usual_minutes_without_tool", "action_taken", "notes"]


def say(msg=""):
    print(msg, flush=True)


def _utf8_stdout():
    """A Windows console or redirect may use cp1252; findings can contain characters it lacks."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


# ------------------------------------------------------------------ settings
def load_settings():
    """pilot.env (KEY=VALUE lines) overridden by the environment. Never holds the password."""
    cfg = dict(DEFAULTS)
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8-sig").splitlines():   # -sig: Notepad may add a BOM
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    if "SHI_PASSWORD" in cfg:
        sys.exit(f"{ENV_FILE} contains SHI_PASSWORD. Remove that line: the password is asked for "
                 "when needed (or set SHI_PASSWORD in the environment) and never stored.")
    for k in SETTINGS:
        if os.environ.get(k):
            cfg[k] = os.environ[k]
    missing = [k for k in ("SHI_SERVER", "SHI_DATABASES") if not cfg.get(k)]
    if missing:
        sys.exit(f"Set {', '.join(missing)} in {ENV_FILE} (copy pilot/pilot.env.example there).")
    return cfg


def collector_env(cfg, need_password=True):
    env = dict(os.environ, **{k: v for k, v in cfg.items() if k in SETTINGS})
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    if need_password and not env.get("SHI_PASSWORD"):
        env["SHI_PASSWORD"] = getpass.getpass(f"Password for {cfg['SHI_USER']} on {cfg['SHI_SERVER']}: ")
    return env


def run(args, env=None, log=None):
    """Run `python -m <args>` from the repo root; stream output (and append it to `log`)."""
    cmd = [sys.executable, "-m", *args]
    env = dict(env or dict(os.environ, PYTHONPATH=str(ROOT)), PYTHONIOENCODING="utf-8")   # Windows pipes default to cp1252
    p = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, encoding="utf-8", errors="replace", bufsize=1)
    fh = open(log, "a", encoding="utf-8") if log else None
    try:
        for line in p.stdout:
            print(line, end="", flush=True)
            if fh:
                fh.write(line)
                fh.flush()
        return p.wait()
    except KeyboardInterrupt:
        p.terminate()
        p.wait()
        say("\nstopped (Ctrl+C)")
        return 130
    finally:
        if fh:
            fh.close()


# ------------------------------------------------------------------ commands
def cmd_check(a):
    cfg = load_settings()
    DATA.mkdir(parents=True, exist_ok=True)
    say(f"Pilot folder: {DATA}")
    say(f"Server {cfg['SHI_SERVER']}:{cfg['SHI_PORT']}, login {cfg['SHI_USER']}, databases {cfg['SHI_DATABASES']}, "
        f"metadata every {cfg.get('SHI_META_EVERY_MIN') or 'snapshot'} min")
    try:
        import pymssql  # noqa: F401
    except ImportError:
        sys.exit("pymssql is not installed: python -m pip install -r collector/requirements.txt")
    say("\n1. Egress self-test (no connection other than SQL Server is possible)")
    rc1 = run(["collector.egress", "selftest", "--report", str(DATA / "egress_selftest.txt")])
    say("\n2. Permission probe (proves the login cannot read or change data; runs every listed query once)")
    rc2 = run(["collector.snapshot", "probe", "--report", str(DATA / "probe.txt")], env=collector_env(cfg))
    ok = rc1 == 0 and rc2 == 0
    say(f"\nCHECK: {'PASS' if ok else 'FAIL'}  (details: {DATA / 'probe.txt'})")
    if ok:
        say("Next: python -m pilot collect")
    return 0 if ok else 1


def cmd_collect(a):
    cfg = load_settings()
    DATA.mkdir(parents=True, exist_ok=True)
    if STOP.exists():
        STOP.unlink()
    minutes = int(a.minutes or a.days * 24 * 60)
    say(f"Collecting every {a.every} s for up to {minutes / 1440:g} days or {a.max_mb:,.0f} MB into {REPO}")
    say(f"Stop any time: python -m pilot stop  (or Ctrl+C). Log: {LOG}")
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(f"--- pilot collect started {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M:%S} UTC\n")
    rc = run(["collector.snapshot", "loop", "--repo", str(REPO), "--every", str(a.every),
              "--max-minutes", str(minutes), "--stop-file", str(STOP), "--max-mb", str(a.max_mb)],
             env=collector_env(cfg), log=LOG)
    say("collector stopped. Check: python -m pilot status")
    if rc == 4:
        say("The collector stopped because SQL Server rejected the login (see above). Fix it, then run "
            "`python -m pilot check` before collecting again.")
    return 0 if rc in (0, 3) else rc


def cmd_stop(a):
    DATA.mkdir(parents=True, exist_ok=True)
    STOP.write_text("stop\n", encoding="utf-8")
    say(f"Stop requested ({STOP}); the collector exits within a few seconds.")
    return 0


def repo_mb():
    return sum(p.stat().st_size for p in (REPO, Path(str(REPO) + "-wal")) if p.exists()) / 1e6


def cmd_status(a):
    if not REPO.exists():
        sys.exit(f"No repository yet at {REPO}. Start with: python -m pilot collect")
    db = sqlite3.connect(f"file:{REPO}?mode=ro", uri=True)
    snaps = db.execute("SELECT COUNT(*), MIN(started_at_utc), MAX(started_at_utc) FROM snapshots "
                       "WHERE finished_at_utc IS NOT NULL").fetchone()
    n, first, last = snaps
    if not n:
        sys.exit("The repository has no finished snapshot yet.")
    t0, t1 = (dt.datetime.fromisoformat(str(x)[:19]) for x in (first, last))
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    days = max((t1 - t0).total_seconds() / 86400, 1 / 1440)
    mb = repo_mb()
    say(f"Repository {REPO}: {mb:,.1f} MB, {n:,} snapshots from {t0:%Y-%m-%d %H:%M} to {t1:%Y-%m-%d %H:%M} UTC")
    age = (now - t1).total_seconds() / 60
    say(f"Last snapshot {age:,.0f} min ago" + ("  <- collector not running?" if age > 5 else " (snapshots arriving)"))
    if (t1 - t0).total_seconds() < 3600:
        # The first snapshot loads all Query Store history and every metadata list, so a few minutes
        # of data overstate the daily growth several times over.
        say("Growth: too early to project (needs an hour of snapshots)")
    else:
        week = mb / days * 7
        tip = ""
        if week > 2000:
            meta = (load_settings().get("SHI_META_EVERY_MIN") if ENV_FILE.exists() else "") or "0"
            tip = ("  <- set SHI_META_EVERY_MIN=5 in pilot.env" if float(meta) < 5 else
                   "  <- raise --max-mb, or cover fewer databases")
        say(f"Growth about {mb / days:,.0f} MB/day; 7 days would be about {week:,.0f} MB{tip}")
    hour_ago = (t1 - dt.timedelta(hours=1)).isoformat(sep=" ")
    bad = db.execute("SELECT r.query_name, COUNT(*), SUM(r.error LIKE 'error 1222:%') FROM query_runs r "
                     "JOIN snapshots s USING (snapshot_id) WHERE r.status = 'error' AND s.started_at_utc >= ? "
                     "GROUP BY 1 ORDER BY 2 DESC", (hour_ago,)).fetchall()
    say("Failed queries in the last hour: " + (", ".join(f"{q} x{c}" for q, c, _ in bad) if bad else "none"))
    if bad and all(c == t for _, c, t in bad):
        say("  All were lock timeouts (error 1222): the collector waits at most 5 s behind a blocking session,")
        say("  then gives way and tries again at the next snapshot. Harmless unless it happens every snapshot.")
    elif bad:
        say("  See the errors: python -m collector.report " + str(REPO))
    say("Largest tables (rows per collection):")
    sizes = []
    for (t,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
        runs = db.execute("SELECT COUNT(DISTINCT snapshot_id) FROM query_runs WHERE query_name = ? AND status = 'ok'",
                          (t,)).fetchone()[0]
        if runs:
            rows = db.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            sizes.append((rows / runs, rows, t))
    for per, rows, t in sorted(sizes, reverse=True)[:6]:
        say(f"  {t:<20} {per:>9,.0f} rows per collection, {rows:>11,} in total")
    return 0


def cmd_report(a):
    if not REPO.exists():
        sys.exit(f"No repository at {REPO}.")
    sys.path.insert(0, str(ROOT))
    from analyzer import analyze_path
    from analyzer.report import to_html, to_json, to_text
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    out = DATA / f"report_{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    say(f"Analysing {REPO} ({repo_mb():,.1f} MB)" + (f", last {a.hours:g} h" if a.hours else "")
        + (f", since {a.since}" if a.since else ""))
    repo, findings = analyze_path(str(REPO), None, a.since, a.hours)
    if not repo.snap_ids:
        sys.exit("No finished snapshot in that window yet. Check the collector: python -m pilot status")
    from analyzer.explain import explain_all, load_model
    ex = explain_all(findings, load_model(a.model))
    (out / "findings.txt").write_text(to_text(repo, findings, ex) + "\n", encoding="utf-8")
    (out / "findings.json").write_text(to_json(repo, findings, ex), encoding="utf-8")
    (out / "report.html").write_text(to_html(repo, findings, ex), encoding="utf-8")
    write_review(out / "findings_review.csv", findings)
    new = sum(f.status == "new" for f in findings)
    say(f"  {len(findings)} findings ({new} new, {len(findings) - new} standing) -> {out / 'report.html'}")

    say("Trust evidence")
    run(["collector.scan", str(REPO)], log=out / "privacy_scan.txt")
    run(["collector.audit", "verify", str(REPO)], log=out / "audit.txt")
    # The self-test reports the pilot's own SQL Server as the one allowed endpoint.
    egress_env = collector_env(load_settings(), need_password=False) if ENV_FILE.exists() else None
    run(["collector.egress", "selftest", "--report", str(out / "egress_selftest.txt")], env=egress_env)
    probe = DATA / "probe.txt"
    tp = ["collector.trustpack", "build", str(REPO), "--scan", str(out / "privacy_scan.txt"),
          "--egress", str(out / "egress_selftest.txt"), "--html", str(out / "trust_pack.html"),
          "--pdf", str(out / "trust_pack.pdf")] + (["--probe", str(probe)] if probe.exists() else [])
    run(tp, log=out / "trust_pack.txt")
    if not probe.exists():
        say("  (no probe.txt: run `python -m pilot check` so the trust pack can show least privilege)")

    (out / "README.txt").write_text(BUNDLE_README.format(
        stamp=stamp, window=f"{repo.start:%Y-%m-%d %H:%M} to {repo.end:%Y-%m-%d %H:%M} UTC",
        repo_note="INCLUDED (--include-repository)" if a.include_repository else
                  "NOT included. The vendor sees only the files listed here."), encoding="utf-8")
    bundle = DATA / f"pilot_bundle_{stamp}.zip"
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(out.iterdir()):
            z.write(p, f"pilot_bundle_{stamp}/{p.name}")
        if a.include_repository:
            z.write(REPO, f"pilot_bundle_{stamp}/repository.sqlite")
    say(f"\nBundle: {bundle}")
    say("Please fill in findings_review.csv (one row per finding) before sending the bundle.")
    return 0


def write_review(path, findings):
    num = {f.key: i + 1 for i, f in enumerate(findings)}
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:   # -sig: Excel opens it as UTF-8
        w = csv.writer(fh)
        w.writerow(REVIEW_COLUMNS)
        for f in findings:
            w.writerow([num[f.key], f"{f.rule_id} {f.rule}", f.severity, f.status,
                        f"{f.first_seen:%Y-%m-%d %H:%M}" if f.first_seen else "", f.title] + [""] * 6)


def cmd_score(a):
    rows = list(csv.DictReader(open(a.review, newline="", encoding="utf-8-sig")))
    real_col, known_col = REVIEW_COLUMNS[6], REVIEW_COLUMNS[7]

    def ans(r, col):
        return (r.get(col) or "").strip().lower()[:1]
    marked = [r for r in rows if ans(r, real_col) in ("y", "n", "u")]
    yes = [r for r in marked if ans(r, real_col) == "y"]
    no = [r for r in marked if ans(r, real_col) == "n"]
    say(f"{len(rows)} findings, {len(marked)} reviewed")
    if not marked:
        return 1
    say(f"  real problems: {len(yes)}, false positives: {len(no)}, unsure: {len(marked) - len(yes) - len(no)}")
    if yes or no:
        say(f"  precision: {100 * len(yes) / (len(yes) + len(no)):.0f}% of the findings judged yes/no were real")
    unknown = [r for r in yes if ans(r, known_col) == "n"]
    say(f"  real problems the team did not already know about: {len(unknown)}")
    acted = [r for r in yes if (r.get("action_taken") or "").strip()]
    say(f"  real problems acted on: {len(acted)}")

    def nums(col):
        out = []
        for r in yes:
            try:
                out.append(float(r.get(col) or ""))
            except ValueError:
                pass
        return out
    tool, usual = nums("minutes_to_confirm"), nums("usual_minutes_without_tool")
    if tool:
        say(f"  minutes to confirm a real finding with the tool: median {sorted(tool)[len(tool) // 2]:g} (n={len(tool)})")
    if usual:
        say(f"  usual minutes without the tool (DBA estimate): median {sorted(usual)[len(usual) // 2]:g} (n={len(usual)})")
    for r in no:
        say(f"  false positive #{r['finding']}: {r['title'][:90]}" + (f"  -- {r['notes']}" if r.get("notes") else ""))
    return 0


BUNDLE_README = """SQL Health Intelligence pilot bundle {stamp}
Window analysed: {window}

findings.txt / report.html / findings.json  Findings with evidence and plain-English explanations.
findings_review.csv                         One row per finding for the DBA to mark: real problem?
                                            already known? minutes to confirm, action taken.
trust_pack.html / .pdf / .txt               Verdicts: least privilege, only listed statements, audit
                                            log intact, no literal values stored, no egress.
privacy_scan.txt                            Every stored value checked against its field class.
audit.txt                                   Hash-chained log of every collector run and statement.
egress_selftest.txt                         Proof that only the SQL Server connection is possible.

repository.sqlite: {repo_note}
"""


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m pilot", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="egress self-test + permission probe")
    c = sub.add_parser("collect", help="run the collector")
    c.add_argument("--days", type=float, default=7)
    c.add_argument("--minutes", type=float, help="run for this many minutes instead of --days (testing)")
    c.add_argument("--every", type=int, default=60, help="seconds between snapshots")
    c.add_argument("--max-mb", type=float, default=2000, help="stop when the repository reaches this size")
    sub.add_parser("status", help="repository size, coverage, growth")
    sub.add_parser("stop", help="stop a running collector")
    r = sub.add_parser("report", help="findings, review sheet and trust pack, zipped")
    g = r.add_mutually_exclusive_group()
    g.add_argument("--hours", type=float, default=24, help="analyse the last N hours (default 24)")
    g.add_argument("--since", help="analyse from this UTC time (YYYY-MM-DD HH:MM)")
    g.add_argument("--all", action="store_true", help="analyse the whole repository")
    r.add_argument("--model", help="GGUF model for plain-English explanations (default SHI_MODEL; else template)")
    r.add_argument("--include-repository", action="store_true",
                   help="also put repository.sqlite in the bundle (only if the customer agrees)")
    s = sub.add_parser("score", help="totals from a filled-in findings_review.csv")
    s.add_argument("review")
    a = ap.parse_args(argv)
    _utf8_stdout()
    if a.cmd == "report":
        if a.all or a.since:
            a.hours = None
    return dict(check=cmd_check, collect=cmd_collect, status=cmd_status, stop=cmd_stop,
                report=cmd_report, score=cmd_score)[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
