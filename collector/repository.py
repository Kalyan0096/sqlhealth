"""Local SQLite repository. One file per monitored environment; it never leaves the
customer's machine unless they choose to share it.

Tables are created from the manifest on first write: every collected row gets snapshot_id
(and database_name for database-scoped queries). Keyed queries are upserts; the rest are
one copy per snapshot.
"""
import datetime as dt
import decimal
import sqlite3
import uuid
from . import audit as _audit
from .privacy import redact_error   # error text can quote values: sanitised at the one write point

SCHEMA_VERSION = 1

BASE = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at_utc TEXT NOT NULL, finished_at_utc TEXT, label TEXT,
    collector_version TEXT, login_name TEXT, product_version TEXT,
    databases TEXT, queries_ok INTEGER, queries_failed INTEGER);
CREATE TABLE IF NOT EXISTS query_runs (
    snapshot_id INTEGER, query_name TEXT, database_name TEXT, status TEXT,
    row_count INTEGER, elapsed_ms INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS lab_fault_log (
    fault TEXT, action TEXT, at_utc TEXT, PRIMARY KEY (fault, action, at_utc));
"""


def to_sqlite(v):
    if v is None or isinstance(v, (int, float, str)):
        return v
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (dt.datetime, dt.date, dt.time)):
        if isinstance(v, dt.datetime) and v.tzinfo is not None:
            v = v.astimezone(dt.timezone.utc).replace(tzinfo=None)
        return v.isoformat(sep=" ") if isinstance(v, dt.datetime) else v.isoformat()
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex().upper()
    if isinstance(v, uuid.UUID):
        return str(v)
    return str(v)


class Repository:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript(BASE)
        self.db.execute(_audit.TABLE)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        self._cols = {}

    def close(self):
        self.db.commit()
        self.db.close()

    # -- snapshots
    def start_snapshot(self, label, collector_version):
        cur = self.db.execute(
            "INSERT INTO snapshots (started_at_utc, label, collector_version) VALUES (?, ?, ?)",
            (utcnow(), label, collector_version))
        self.db.commit()
        return cur.lastrowid

    def finish_snapshot(self, snapshot_id, **fields):
        fields["finished_at_utc"] = utcnow()
        sets = ", ".join(f"{k} = ?" for k in fields)
        self.db.execute(f"UPDATE snapshots SET {sets} WHERE snapshot_id = ?", (*fields.values(), snapshot_id))
        self.db.commit()

    def last_snapshot_time(self):
        row = self.db.execute(
            "SELECT MAX(started_at_utc) FROM snapshots WHERE finished_at_utc IS NOT NULL").fetchone()
        return row[0]

    def last_ok_run(self, query):
        row = self.db.execute(
            "SELECT MAX(s.started_at_utc) FROM query_runs r JOIN snapshots s ON s.snapshot_id = r.snapshot_id "
            "WHERE r.query_name = ? AND r.status = 'ok'", (query,)).fetchone()
        return dt.datetime.fromisoformat(row[0]) if row and row[0] else None

    def log_run(self, snapshot_id, query, database, status, rows, ms, error=None):
        self.db.execute("INSERT INTO query_runs VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (snapshot_id, query, database, status, rows, ms, redact_error(error)))

    def audit(self, event, detail):
        """Append to the hash-chained audit log (collector.audit)."""
        _audit.append(self.db, utcnow(), event, detail)
        self.db.commit()

    # -- data
    def _ensure_table(self, table, columns, key):
        known = self._cols.get(table)
        if known is None:
            self.db.execute(f'CREATE TABLE IF NOT EXISTS "{table}" (snapshot_id INTEGER)')
            known = {r[1] for r in self.db.execute(f'PRAGMA table_info("{table}")')}
            self._cols[table] = known
        for c in columns:
            if c not in known:
                self.db.execute(f'ALTER TABLE "{table}" ADD COLUMN "{c}"')
                known.add(c)
        if key:
            cols = ", ".join(f'"{c}"' for c in key)
            self.db.execute(f'CREATE UNIQUE INDEX IF NOT EXISTS "ux_{table}" ON "{table}" ({cols})')
        else:
            self.db.execute(f'CREATE INDEX IF NOT EXISTS "ix_{table}_snap" ON "{table}" (snapshot_id)')

    def write(self, table, rows, snapshot_id, database=None, key=()):
        if not rows:
            return 0
        rows = [{"snapshot_id": snapshot_id, **({"database_name": database} if database else {}),
                 **{k: to_sqlite(v) for k, v in r.items()}} for r in rows]
        columns = list(dict.fromkeys(c for r in rows for c in r))
        full_key = (("database_name",) if database and key else ()) + tuple(key)
        self._ensure_table(table, columns, full_key)
        verb = "INSERT OR REPLACE" if key else "INSERT"
        cols = ", ".join(f'"{c}"' for c in columns)
        marks = ", ".join("?" for _ in columns)
        self.db.executemany(f'{verb} INTO "{table}" ({cols}) VALUES ({marks})',
                            [tuple(r.get(c) for c in columns) for r in rows])
        self.db.commit()
        return len(rows)


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat(sep=" ", timespec="seconds")
