"""Audit log (M9): what the collector did, in a hash chain inside the repository.

Every collector process writes a `collector_start` entry (version, code fingerprint,
manifest fingerprint). Every snapshot writes one `snapshot` entry: the server endpoint,
the login, the privilege-guard result, every statement it sent (identified by the SHA-256
of its text and matched against manifest.py), and how many rows it wrote per table.
A statement that is not in the manifest is recorded under "unlisted" by hash.

Each entry's hash covers the previous entry's hash, so an edited, deleted or reordered
entry breaks the chain from that point on. The trust pack prints the last hash: write it
down, and any later rewrite of the history before it is detectable.

    python -m collector.audit verify repository.sqlite
"""
import hashlib
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

from . import manifest

GENESIS = "0" * 64
TABLE = """CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY, at_utc TEXT NOT NULL, event TEXT NOT NULL, detail TEXT,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL)"""


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def entry_hash(prev_hash, seq, at_utc, event, detail):
    return sha(f"{prev_hash}|{seq}|{at_utc}|{event}|{detail}")


def append(db, at_utc, event, detail):
    """Add one entry to the chain (the caller commits)."""
    row = db.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
    text = json.dumps(detail, sort_keys=True, separators=(",", ":"))
    db.execute("INSERT INTO audit_log VALUES (?, ?, ?, ?, ?, ?)",
               (seq, at_utc, event, text, prev, entry_hash(prev, seq, at_utc, event, text)))


def allowed_statements():
    """hash -> name for every statement the collector may send (USE [db] is recorded by name)."""
    out = {sha(q.sql): q.name for q in manifest.QUERIES}
    out.update({sha(q.sql13): q.name for q in manifest.QUERIES if q.sql13})   # SQL Server 2016 variants
    out[sha(manifest.PRIVILEGE_GUARD)] = "privilege_guard"
    out[sha(manifest.SESSION_SETUP)] = "session_setup"
    out[sha(manifest.VERSION_QUERY)] = "version_query"
    return out


def manifest_fingerprint():
    return sha("\n".join(sorted(allowed_statements())))


def code_fingerprint():
    """SHA-256 over the collector's own source files (tests excluded), in name order."""
    h = hashlib.sha256()
    for p in sorted(Path(__file__).resolve().parent.glob("*.py")):
        h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


class AuditCursor:
    """Wraps a DB-API cursor and records every statement sent through it (by hash, never text)."""

    def __init__(self, cur):
        self._cur, self._allowed = cur, allowed_statements()
        self.statements, self.unlisted = Counter(), []

    def execute(self, sql, params=None):
        if sql.startswith("USE [") and sql.endswith("]"):
            self.statements["use"] += 1
        else:
            h = sha(sql)
            name = self._allowed.get(h)
            if name:
                self.statements[name] += 1
            else:
                self.unlisted.append(h[:16])
        return self._cur.execute(sql, params) if params else self._cur.execute(sql)

    def __getattr__(self, name):
        return getattr(self._cur, name)


def verify(db):
    """Recompute the chain. Returns a dict the trust pack and the CLI both print."""
    has = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_log'").fetchone()
    rows = db.execute("SELECT seq, at_utc, event, detail, prev_hash, hash FROM audit_log ORDER BY seq").fetchall() \
        if has else []   # repositories from collector < 0.7.0 have no audit log
    prev, broken, unlisted, events = GENESIS, None, [], Counter()
    statements, manifests, codes, endpoints, guard_fail = Counter(), set(), set(), set(), 0
    for i, (seq, at, event, detail, p, h) in enumerate(rows):
        if broken is None and (seq != i + 1 or p != prev or entry_hash(p, seq, at, event, detail) != h):
            broken = seq
        prev = h
        events[event] += 1
        d = json.loads(detail or "{}")
        if event == "collector_start":
            manifests.add(d.get("manifest_fingerprint"))
            codes.add(d.get("code_fingerprint"))
        if event == "snapshot":
            statements.update(d.get("statements", {}))
            unlisted += d.get("unlisted", [])
            endpoints.add(d.get("server"))
            guard_fail += bool(d.get("guard_flags"))
    return dict(entries=len(rows), intact=broken is None and bool(rows), broken_at=broken,
                first=rows[0][1] if rows else None, last=rows[-1][1] if rows else None,
                last_hash=rows[-1][5] if rows else None, events=dict(events),
                statements=dict(statements), unlisted=sorted(set(unlisted)),
                manifest_fingerprints=sorted(x for x in manifests if x),
                manifest_matches=manifests == {manifest_fingerprint()},
                code_fingerprints=sorted(x for x in codes if x),
                endpoints=sorted(x for x in endpoints if x), guard_failures=guard_fail)


def format_verify(v):
    lines = [f"Audit log: {v['entries']} entries, {v['first']} to {v['last']} UTC",
             f"  chain: {'intact' if v['intact'] else ('no audit log (repository from collector < 0.7.0)' if not v['entries'] else 'BROKEN at entry ' + str(v['broken_at']))}"
             + (f", last hash {v['last_hash']}" if v["last_hash"] else ""),
             f"  events: {', '.join(f'{k} {n}' for k, n in sorted(v['events'].items()))}",
             f"  server endpoints contacted: {', '.join(v['endpoints']) or '-'}",
             f"  statements sent: {sum(v['statements'].values()):,} "
             f"({', '.join(f'{k} {n}' for k, n in sorted(v['statements'].items()))})",
             f"  statements not in the manifest: {len(v['unlisted'])}"
             + (f" ({', '.join(v['unlisted'][:10])})" if v["unlisted"] else ""),
             f"  manifest fingerprint matches this collector's manifest.py: {'yes' if v['manifest_matches'] else 'NO'}",
             f"  privilege guard failures: {v['guard_failures']}"]
    ok = v["intact"] and not v["unlisted"] and v["manifest_matches"] and not v["guard_failures"]
    lines.append(f"  result: {'PASS' if ok else 'FAIL'}")
    return "\n".join(lines), ok


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) != 2 or argv[0] != "verify":
        print(__doc__.strip().splitlines()[-1])
        return 2
    db = sqlite3.connect(f"file:{argv[1]}?mode=ro", uri=True)
    text, ok = format_verify(verify(db))
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
