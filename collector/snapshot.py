"""SQL Health Intelligence collector (M4).

    python -m collector.snapshot probe   --report results/06_collector_probe.txt
    python -m collector.snapshot once    --repo repository.sqlite [--label before_faults]
    python -m collector.snapshot loop    --repo repository.sqlite --every 60 --stop-file /tmp/stop
    python -m collector.snapshot import-faults --repo repository.sqlite --file faults.txt

Connection comes from the environment, never from the command line:
    SHI_SERVER (127.0.0.1)  SHI_PORT (1433)  SHI_USER (shi_collector)  SHI_PASSWORD
    SHI_DATABASES (comma-separated; default WideWorldImporters)
"""
import argparse
import re
import datetime as dt
import os
import sys
import time
from pathlib import Path

from . import audit, egress, manifest
from .privacy import TRANSFORMS, redact_error
from .repository import Repository, to_sqlite

VERSION = "0.8.1"
SINCE_OVERLAP = dt.timedelta(minutes=20)   # re-read the last few Query Store intervals
EPOCH = "1900-01-01 00:00:00"


class PrivilegeError(RuntimeError):
    pass


def endpoint():
    return os.environ.get("SHI_SERVER", "127.0.0.1"), int(os.environ.get("SHI_PORT", "1433"))


class ConnectError(Exception):
    """Could not open a session. `final` = retrying cannot help (rejected login, missing database):
    the loop stops instead of failing a login every minute, which would fill the server's security
    log and could lock the login out."""

    def __init__(self, msg, final=False):
        super().__init__(msg)
        self.final = final


def connect(database):
    import pymssql
    pw = os.environ.get("SHI_PASSWORD")
    if not pw:
        sys.exit("SHI_PASSWORD is not set")
    try:
        return pymssql.connect(
            server=os.environ.get("SHI_SERVER", "127.0.0.1"), port=os.environ.get("SHI_PORT", "1433"),
            user=os.environ.get("SHI_USER", "shi_collector"), password=pw, database=database,
            appname="sql-health-intelligence-collector", login_timeout=15, timeout=120,
            tds_version="7.4", as_dict=True, autocommit=True)
    except pymssql.Error as e:
        raise connect_error(e) from None


def connect_error(e):
    """Turn a driver error into one plain sentence (no server, login or database names: it is logged)."""
    code = e.args[0] if e.args and isinstance(e.args[0], int) else None
    if code == 18456:
        return ConnectError("SQL Server rejected the login (error 18456): wrong password, the login does not "
                            "exist, or the server accepts Windows logins only (it needs mixed-mode "
                            "authentication). Not retrying.", final=True)
    if code == 4060:
        return ConnectError("The login works but cannot open the database (error 4060): check the name in "
                            "SHI_DATABASES and that the collector user was created in it. Not retrying.", final=True)
    return ConnectError(f"Could not connect to SQL Server ({redact_error(e)}). Check SHI_SERVER and SHI_PORT, "
                        "that TCP/IP is enabled on the instance, and the firewall. Will retry.")


def open_cursor(conn, audited=False):
    """A cursor with the session options set (manifest.SESSION_SETUP). Audited cursors record
    every statement they send, by hash, for the audit log."""
    cur = audit.AuditCursor(conn.cursor()) if audited else conn.cursor()
    cur.execute(manifest.SESSION_SETUP)
    return cur


def databases():
    return [d.strip() for d in os.environ.get("SHI_DATABASES", "WideWorldImporters").split(",") if d.strip()]


def run(cur, sql, params=None):
    cur.execute(sql, params) if params else cur.execute(sql)
    return [dict(r) for r in cur.fetchall()] if cur.description else []


def use(cur, db):
    cur.execute(f"USE [{db.replace(']', ']]')}]")


def privilege_guard(cur, allow_privileged=False):
    row = run(cur, manifest.PRIVILEGE_GUARD)[0]
    flags = [k for k, v in row.items() if k != "login_name" and v == 1]
    if flags and not allow_privileged:
        raise PrivilegeError(f"login {row['login_name']} has more privilege than the collector "
                             f"needs ({', '.join(flags)}). Use the shi_collector login.")
    return row


def major_version(cur):
    return int(run(cur, manifest.VERSION_QUERY)[0]["v"])


def collect(repo, label, allow_privileged=False):
    dbs = databases()
    conn = connect(dbs[0])
    cur = open_cursor(conn, audited=True)
    host, port = endpoint()
    try:
        guard = privilege_guard(cur, allow_privileged)
    except PrivilegeError:
        flags = [k for k, v in run(cur, manifest.PRIVILEGE_GUARD)[0].items() if k != "login_name" and v == 1]
        repo.audit("refused", {"server": f"{host}:{port}", "guard_flags": flags})
        conn.close()
        raise
    major = major_version(cur)
    written = {}
    last = repo.last_snapshot_time()
    since = EPOCH if not last else (dt.datetime.fromisoformat(last) - SINCE_OVERLAP).isoformat(sep=" ", timespec="seconds")
    sid = repo.start_snapshot(label, VERSION)
    ok = failed = 0
    product = None
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    for q in manifest.QUERIES:
        if major < q.min_major:
            continue
        every = (float(os.environ.get("SHI_SLOW_EVERY_MIN", q.every_minutes)) if q.every_minutes
                 else meta_every() if q.meta else 0)
        if every:
            last = repo.last_ok_run(q.name)
            if last and (now - last).total_seconds() < every * 60 - 30:
                continue
        targets = [None] if q.scope == "server" else dbs
        for db in targets:
            t0 = time.monotonic()
            try:
                if db:
                    use(cur, db)
                rows = run(cur, q.sql_for(major), {"since": since} if q.incremental else None)
                if q.transform:
                    rows = [TRANSFORMS[q.transform](r) for r in rows]
                n = repo.write(q.name, rows, sid, database=db, key=q.key)
                written[q.name] = written.get(q.name, 0) + n
                repo.log_run(sid, q.name, db, "ok", n, int((time.monotonic() - t0) * 1000))
                ok += 1
                if q.name == "server_info" and rows:
                    product = rows[0]["product_version"]
            except Exception as e:  # one failing query must not stop the snapshot
                repo.log_run(sid, q.name, db, "expected_fail" if q.optional else "error", 0,
                             int((time.monotonic() - t0) * 1000), str(e)[:500])
                failed += 0 if q.optional else 1
    conn.close()
    repo.finish_snapshot(sid, login_name=guard["login_name"], product_version=product,
                         databases=",".join(dbs), queries_ok=ok, queries_failed=failed)
    repo.audit("snapshot", {
        "snapshot_id": sid, "server": f"{host}:{port}", "login": guard["login_name"],
        "databases": dbs, "guard_flags": [k for k, v in guard.items() if k != "login_name" and v == 1],
        "statements": dict(cur.statements), "unlisted": cur.unlisted, "rows_written": written,
        "queries_ok": ok, "queries_failed": failed,
        "egress_blocked": [t for t, v in egress.attempts() if v == "blocked"]})
    return sid, ok, failed


def start(repo, mode):
    """Audit entry for a collector process: what code and which manifest are running."""
    host, port = endpoint()
    repo.audit("collector_start", {"mode": mode, "collector_version": VERSION,
                                   "code_fingerprint": audit.code_fingerprint(),
                                   "manifest_fingerprint": audit.manifest_fingerprint(),
                                   "egress_guard": f"only {host}:{port}"})


def cmd_once(a):
    repo = Repository(a.repo)
    start(repo, "once")
    sid, ok, failed = collect(repo, a.label, a.allow_privileged)
    repo.close()
    print(f"snapshot {sid}: {ok} queries ok, {failed} failed")
    return 1 if failed else 0


def repo_mb(path):
    """Size of the repository on disk, including SQLite's write-ahead log."""
    return sum(os.path.getsize(p) for p in (path, path + "-wal", path + "-journal") if os.path.exists(p)) / 1e6


def cmd_loop(a):
    repo = Repository(a.repo)
    start(repo, "loop")
    stop = Path(a.stop_file) if a.stop_file else None
    deadline = time.monotonic() + a.max_minutes * 60
    while time.monotonic() < deadline:
        t0 = time.monotonic()
        try:
            sid, ok, failed = collect(repo, a.label, a.allow_privileged)
            print(f"{dt.datetime.now(dt.timezone.utc):%H:%M:%S} snapshot {sid}: {ok} ok, {failed} failed, "
                  f"repository {repo_mb(a.repo):,.1f} MB", flush=True)
        except PrivilegeError:
            raise
        except ConnectError as e:
            print(f"{dt.datetime.now(dt.timezone.utc):%H:%M:%S} snapshot failed: {e}", flush=True)
            if e.final:
                repo.close()
                return 4
        except Exception as e:
            print(f"{dt.datetime.now(dt.timezone.utc):%H:%M:%S} snapshot failed: {redact_error(e)}", flush=True)
        if a.max_mb and repo_mb(a.repo) >= a.max_mb:
            repo.close()
            print(f"repository reached {repo_mb(a.repo):,.1f} MB (limit --max-mb {a.max_mb}); stopping", flush=True)
            return 3
        while time.monotonic() - t0 < a.every:
            if stop and stop.exists():
                repo.close()
                print("stop file seen; exiting", flush=True)
                return 0
            time.sleep(1)
    repo.close()
    return 0


def verify_permission(cur, obj, perm):
    """Try the operation in a form that cannot touch a row. Denied = safe."""
    schema, name = obj.split(".", 1)
    q = f"[{schema.replace(']', ']]')}].[{name.replace(']', ']]')}]"
    if perm == "execute":
        return "LEAK? (EXECUTE is never attempted; investigate manually)"
    col = None
    if perm in ("insert", "update"):
        rows = run(cur, manifest.INSERTABLE_COLUMN, (obj,))
        if not rows:
            return "safe (no writable column)"
        col = f"[{rows[0]['name'].replace(']', ']]')}]"
    stmt = {"select": f"SELECT TOP (0) * FROM {q}",
            "insert": f"INSERT INTO {q} ({col}) SELECT NULL WHERE 1 = 0",
            "update": f"UPDATE {q} SET {col} = NULL WHERE 1 = 0",
            "delete": f"DELETE FROM {q} WHERE 1 = 0"}[perm]
    try:
        cur.execute(f"BEGIN TRAN; {stmt}; ROLLBACK;")
        return "LEAK (statement was allowed)"
    except Exception as e:
        msg = str(e)
        code = re.search(r"\((\d+),", msg)
        try:
            cur.execute("IF @@TRANCOUNT > 0 ROLLBACK;")
        except Exception:
            pass
        reason = {"229": "permission denied", "230": "permission denied",
                  "13559": "engine blocks direct writes to temporal history tables"}.get(
            code.group(1) if code else "", msg[:80])
        return f"safe: denied ({code.group(1) if code else '?'} {reason})"


def cmd_probe(a):
    """Prove the login is least-privilege: list its permissions, run every manifest query,
    and confirm it cannot read, write or execute anything in the user databases."""
    out, bad = [], 0
    p = out.append
    dbs = databases()
    try:
        conn = connect(dbs[0])
    except ConnectError as e:
        text = f"Collector probe  version={VERSION}\n\n{e}\n\nRESULT: FAIL (could not connect)"
        print(text)
        if a.report:
            Path(a.report).write_text(text + "\n", encoding="utf-8")
        return 1
    cur = open_cursor(conn)
    guard = run(cur, manifest.PRIVILEGE_GUARD)[0]
    p(f"Collector probe  version={VERSION}  utc={dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M:%S}")
    p(f"login={guard['login_name']}  server={run(cur, 'SELECT CAST(SERVERPROPERTY(%s) AS nvarchar(64)) AS v', ('ProductVersion',))[0]['v']}")
    p("\n--- 1. Privilege guard (every flag must be 0)")
    for k, v in guard.items():
        if k != "login_name":
            p(f"  {k:<20} {v}")
            bad += v == 1
    major = major_version(cur)
    for db in dbs:
        use(cur, db)
        p(f"\n--- 2. Effective permissions in [{db}]")
        for r in run(cur, manifest.MY_PERMISSIONS):
            p(f"  {r['scope']:<9} {r['permission_name']}")

        p(f"\n--- 3. Data access in [{db}] (every column must be 0)")
        rows = run(cur, manifest.DATA_ACCESS_CHECK)
        flagged = [r for r in rows if any(r[c] == 1 for c in r if c.startswith("can_"))]
        p(f"  objects checked: {len(rows)}   flagged by HAS_PERMS_BY_NAME: {len(flagged)}")
        if flagged:
            p("  Verifying each flag with a zero-row statement (WHERE 1 = 0, rolled back; no row is read or written):")
        for r in flagged:
            for perm in [c[4:] for c in r if c.startswith("can_") and r[c] == 1]:
                verdict = verify_permission(cur, r["object_name"], perm)
                p(f"    {r['object_name']:<45} {perm:<8} {verdict}")
                bad += verdict.startswith("LEAK")
        user_tables = [r["object_name"] for r in rows if r["type_desc"] == "USER_TABLE"]
        if user_tables:
            t = user_tables[0]
            try:  # TOP (0): even if this were allowed, no row would be read
                run(cur, f"SELECT TOP (0) * FROM {'.'.join('[' + x + ']' for x in t.split('.', 1))}")
                p(f"  LEAK SELECT TOP (0) FROM {t} succeeded")
                bad += 1
            except Exception as e:
                p(f"  SELECT TOP (0) FROM {t}: denied as expected ({str(e).split('DB-Lib')[0][:120].strip()})")

    p("\n--- 4. Manifest queries as this login")
    p(f"  {'query':<20} {'database':<20} {'status':<14} {'rows':>7}  note")
    for q in manifest.QUERIES:
        if major < q.min_major:
            p(f"  {q.name:<20} {'':<20} {'skipped':<14} {'':>7}  needs major {q.min_major}")
            continue
        for db in ([None] if q.scope == "server" else dbs):
            try:
                if db:
                    use(cur, db)
                rows = run(cur, q.sql_for(major), {"since": EPOCH} if q.incremental else None)
                extra = ""
                if q.name == "stats_meta":
                    extra = (f"last_updated non-null {sum(r['last_updated'] is not None for r in rows)}/{len(rows)}, "
                             f"modification_counter non-null {sum(r['modification_counter'] is not None for r in rows)}/{len(rows)}")
                p(f"  {q.name:<20} {db or '(server)':<20} {'ok':<14} {len(rows):>7}  {extra or q.note}")
            except Exception as e:
                status = "expected_fail" if q.optional else "FAIL"
                bad += 0 if q.optional else 1
                p(f"  {q.name:<20} {db or '(server)':<20} {status:<14} {'':>7}  {str(e)[:160]}")
    conn.close()
    p(f"\nRESULT: {'PASS' if bad == 0 else f'FAIL ({bad} problems)'}")
    text = "\n".join(out)
    print(text)
    if a.report:
        Path(a.report).write_text(text + "\n", encoding="utf-8")
    return 0 if bad == 0 else 1


def cmd_import_faults(a):
    """Lab only: load ground truth (Lab.FaultLog, exported by sa) for M5 scoring."""
    repo = Repository(a.repo)
    n = 0
    for line in Path(a.file).read_text(encoding="utf-8").splitlines():
        parts = [x.strip() for x in line.split("|")]
        if len(parts) == 3 and parts[0] and not parts[0].startswith("-"):
            repo.db.execute("INSERT OR IGNORE INTO lab_fault_log VALUES (?, ?, ?)",
                            (parts[0], parts[1], to_sqlite(parts[2].replace("T", " "))))
            n += 1
    repo.close()
    print(f"imported {n} fault log rows")
    return 0


def meta_every():
    """Minutes between metadata collections (SHI_META_EVERY_MIN; 0 or unset = every snapshot)."""
    v = os.environ.get("SHI_META_EVERY_MIN", "").strip() or "0"
    try:
        m = float(v)
    except ValueError:
        sys.exit(f"SHI_META_EVERY_MIN must be a number of minutes, got {v!r}")
    if not 0 <= m <= manifest.META_EVERY_MAX:
        sys.exit(f"SHI_META_EVERY_MIN must be between 0 and {manifest.META_EVERY_MAX} "
                 "(the analyzer needs to see index/statistics/code changes within minutes)")
    return m


def main(argv=None):
    ap = argparse.ArgumentParser(prog="collector.snapshot")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("probe"); s.add_argument("--report")
    for name in ("once", "loop"):
        s = sub.add_parser(name)
        s.add_argument("--repo", required=True)
        s.add_argument("--label", default=name)
        s.add_argument("--allow-privileged", action="store_true",
                       help="dev only: let a sysadmin login run the collector")
        if name == "loop":
            s.add_argument("--every", type=int, default=60, help="seconds between snapshots")
            s.add_argument("--max-minutes", type=int, default=120)
            s.add_argument("--stop-file")
            s.add_argument("--max-mb", type=float, default=0,
                           help="stop cleanly when the repository reaches this size (0 = no limit)")
    s = sub.add_parser("import-faults"); s.add_argument("--repo", required=True); s.add_argument("--file", required=True)
    a = ap.parse_args(argv)
    if a.cmd in ("once", "loop"):
        meta_every()                          # fail fast on a bad setting
    if a.cmd != "import-faults":
        egress.install_guard([endpoint()])   # Python-level sockets may reach SQL Server only
    return {"probe": cmd_probe, "once": cmd_once, "loop": cmd_loop,
            "import-faults": cmd_import_faults}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
