"""M9: audit log, egress self-test, field manifest.  python -m pytest collector/tests -q"""
import sqlite3
import subprocess
import sys
from pathlib import Path

from collector import audit, egress, fields, scan, snapshot
from collector.repository import Repository
from collector.tests.test_collector import SAFE, FakeConn

ROOT = Path(__file__).resolve().parents[2]


def _collected(tmp_path, monkeypatch, n=2):
    monkeypatch.setattr(snapshot, "connect", lambda db: FakeConn(SAFE))
    repo = Repository(tmp_path / "r.sqlite")
    snapshot.start(repo, "once")
    for _ in range(n):
        snapshot.collect(repo, "t")
    repo.close()
    return tmp_path / "r.sqlite"


def test_audit_chain_records_every_statement(tmp_path, monkeypatch):
    path = _collected(tmp_path, monkeypatch)
    v = audit.verify(sqlite3.connect(path))
    assert v["intact"] and v["entries"] == 3 and v["events"] == {"collector_start": 1, "snapshot": 2}
    assert v["unlisted"] == [] and v["manifest_matches"] and v["guard_failures"] == 0
    assert v["endpoints"] == ["127.0.0.1:1433"]
    assert v["statements"]["session_setup"] == 2 and v["statements"]["privilege_guard"] == 2
    assert v["statements"]["wait_stats"] == 2 and v["statements"]["use"] >= 2
    text, ok = audit.format_verify(v)
    assert ok and "result: PASS" in text


def test_audit_detects_tampering(tmp_path, monkeypatch):
    path = _collected(tmp_path, monkeypatch)
    db = sqlite3.connect(path)
    db.execute("UPDATE audit_log SET detail = replace(detail, '127.0.0.1', '10.0.0.9') WHERE seq = 2")
    db.commit()
    assert audit.verify(db)["broken_at"] == 2
    db.execute("DELETE FROM audit_log WHERE seq = 2")   # deleting instead of editing
    db.commit()
    assert not audit.verify(db)["intact"]


def test_audit_flags_statements_outside_the_manifest():
    class Cur:
        def execute(self, sql, params=None):
            return None
    cur = audit.AuditCursor(Cur())
    cur.execute("SELECT name FROM sys.tables")
    cur.execute("USE [WideWorldImporters]")
    assert len(cur.unlisted) == 1 and cur.statements["use"] == 1


def test_refused_login_is_audited(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "connect", lambda db: FakeConn({**SAFE, "is_sysadmin": 1}))
    repo = Repository(tmp_path / "r.sqlite")
    try:
        snapshot.collect(repo, "t")
    except snapshot.PrivilegeError:
        pass
    repo.close()
    v = audit.verify(sqlite3.connect(tmp_path / "r.sqlite"))
    assert v["events"] == {"refused": 1} and v["intact"]


def test_repository_with_audit_passes_privacy_scan(tmp_path, monkeypatch):
    path = _collected(tmp_path, monkeypatch)
    findings, checked = scan.scan_fields(sqlite3.connect(path))
    assert checked["audit"] == 3
    assert [f for f in findings if f[0] == "audit_log"] == []


def test_static_check_allows_only_the_driver():
    found = egress.static_check()
    assert all(v.startswith("allowed") for _, _, v in found), found
    assert ("collector/snapshot.py", "pymssql", egress.ALLOWED_IMPORTS["collector/snapshot.py"]["pymssql"]) \
        in [(f, m, v.replace("allowed: ", "")) for f, m, v in found]
    assert not [f for f, _, _ in found if f.startswith("analyzer/")]     # the analyzer has no network code


def test_static_check_catches_a_network_import(tmp_path):
    (tmp_path / "collector").mkdir()
    (tmp_path / "analyzer").mkdir()
    (tmp_path / "analyzer" / "x.py").write_text("import json\nfrom urllib.request import urlopen\n")
    assert egress.static_check(tmp_path) == [("analyzer/x.py", "urllib.request", "NOT ALLOWED")]


def test_guard_selftest_blocks_outside_connections():
    # In a child process: the guard patches the socket module for the whole process.
    r = subprocess.run([sys.executable, "-m", "collector.egress", "selftest"], cwd=ROOT,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("blocked before any packet was sent") == 4


STRACE = """\
4242  connect(5, {sa_family=AF_INET, sin_port=htons(1433), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS
4242  sendto(5, ""..., 120, 0, NULL, 0) = 120
4243  connect(7, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT
4244  connect(8, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2606:4700::1111", &sin6_addr), sin6_scope_id=0}, 28) = 0
4244  sendto(9, ""..., 30, MSG_NOSIGNAL, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.2")}, 16) = 30
4245  connect(5, {sa_family=AF_UNSPEC, sa_data="\\0\\0"}, 16) = 0
"""


def test_strace_summary():
    s = egress.summarize_strace(STRACE, [("127.0.0.1", 1433)])
    assert s["inet"] == {"127.0.0.1:1433": 1, "2606:4700::1111:443": 1, "10.0.0.2:53": 1}
    assert set(s["outside"]) == {"2606:4700::1111:443", "10.0.0.2:53"}
    assert s["local"] == {'"/var/run/nscd/socket"': 1} and s["other"] == {"AF_UNSPEC": 1}
    assert "AF_UNSPEC" in egress.format_trace("t", s)
    clean = egress.summarize_strace(STRACE.splitlines()[0], [("127.0.0.1", 1433)])
    assert clean["outside"] == {} and "PASS" in egress.format_trace("t", clean)


def test_field_manifest_is_current():
    """docs/field_manifest.md is generated from fields.py + manifest.py; regenerate with
    python -m collector.trustpack manifest > docs/field_manifest.md"""
    from collector import trustpack
    assert (ROOT / "docs" / "field_manifest.md").read_text(encoding="utf-8") == trustpack.field_manifest_md() + "\n"


def test_every_field_has_a_described_kind():
    from collector import trustpack
    kinds = {k for cols in fields.FIELDS.values() for k in cols.values()}
    assert kinds <= set(trustpack.KIND_TEXT), kinds - set(trustpack.KIND_TEXT)
    assert set(fields.FIELDS) - {"sqlite_sequence"} <= set(fields.TABLE_PURPOSE)
