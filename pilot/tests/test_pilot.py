"""Offline tests of the pilot kit (no SQL Server): python -m pytest pilot/tests -q"""
import csv
import importlib
import shutil
import zipfile
from pathlib import Path

import pytest

RUN = Path("results/47311075914/repository.sqlite")


@pytest.fixture
def pilot(tmp_path, monkeypatch):
    monkeypatch.setenv("SHI_PILOT_DIR", str(tmp_path))
    for k in ("SHI_SERVER", "SHI_PORT", "SHI_DATABASES", "SHI_PASSWORD", "SHI_META_EVERY_MIN"):
        monkeypatch.delenv(k, raising=False)
    import pilot.__main__ as m
    m = importlib.reload(m)
    shutil.copy(RUN, tmp_path / "repository.sqlite")
    return m, tmp_path


def test_settings_come_from_pilot_env_and_never_hold_the_password(pilot):
    m, d = pilot
    (d / "pilot.env").write_text("SHI_SERVER=db1\nSHI_DATABASES=AppDb\n# comment\n")
    cfg = m.load_settings()
    assert cfg["SHI_SERVER"] == "db1" and cfg["SHI_PORT"] == "1433" and cfg["SHI_META_EVERY_MIN"] == "5"
    (d / "pilot.env").write_text("SHI_SERVER=db1\nSHI_DATABASES=AppDb\nSHI_PASSWORD=secret\n")
    with pytest.raises(SystemExit, match="contains SHI_PASSWORD"):
        m.load_settings()


def test_pilot_env_saved_with_a_bom_still_reads(pilot):
    m, d = pilot
    (d / "pilot.env").write_bytes("SHI_SERVER=db1\nSHI_DATABASES=AppDb\n".encode("utf-8-sig"))
    assert m.load_settings()["SHI_SERVER"] == "db1"


def test_report_files_are_utf8(pilot):
    m, d = pilot
    assert m.main(["report", "--hours", "0.25"]) == 0
    out = next(d.glob("report_*"))
    assert "\u2192" in (out / "report.html").read_bytes().decode("utf-8")       # the arrow that cp1252 lacks


def test_missing_server_is_reported(pilot):
    m, d = pilot
    (d / "pilot.env").write_text("SHI_DATABASES=AppDb\n")
    with pytest.raises(SystemExit, match="SHI_SERVER"):
        m.load_settings()


def test_status_runs_on_a_lab_repository(pilot, capsys):
    m, _ = pilot
    assert m.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "32 snapshots" in out and "lock timeouts (error 1222)" in out
    assert "too early to project" in out and "MB/day" not in out      # 31 minutes of lab data


def test_report_writes_a_bundle_without_the_repository(pilot):
    m, d = pilot
    (d / "pilot.env").write_text("SHI_SERVER=db1.test\nSHI_PORT=1500\nSHI_DATABASES=AppDb\n")
    assert m.main(["report", "--all"]) == 0
    out = next(d.glob("report_*"))
    for name in ("findings.txt", "findings.json", "report.html", "findings_review.csv", "trust_pack.html",
                 "privacy_scan.txt", "audit.txt", "egress_selftest.txt", "README.txt"):
        assert (out / name).exists(), name
    assert "db1.test:1500" in (out / "egress_selftest.txt").read_text()   # the pilot's server, not the default
    names = zipfile.ZipFile(next(d.glob("pilot_bundle_*.zip"))).namelist()
    assert not any(n.endswith("repository.sqlite") for n in names)
    rows = list(csv.reader(open(out / "findings_review.csv")))
    assert rows[0][6].startswith("real_problem") and len(rows) == 28        # header + 27 findings


def test_report_can_include_the_repository_when_asked(pilot):
    m, d = pilot
    assert m.main(["report", "--hours", "0.25", "--include-repository"]) == 0
    names = zipfile.ZipFile(next(d.glob("pilot_bundle_*.zip"))).namelist()
    assert any(n.endswith("repository.sqlite") for n in names)


def test_score_counts_the_review(pilot, tmp_path, capsys):
    m, _ = pilot
    p = tmp_path / "review.csv"
    with open(p, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(m.REVIEW_COLUMNS)
        w.writerow(["1", "1 Plan regression", "high", "new", "", "a", "yes", "no", "10", "120", "forced plan", ""])
        w.writerow(["2", "4 Missing index", "low", "new", "", "b", "no", "", "", "", "", "known noise"])
        w.writerow(["3", "8 Index hygiene", "low", "new", "", "c", "", "", "", "", "", ""])
    assert m.main(["score", str(p)]) == 0
    out = capsys.readouterr().out
    assert "3 findings, 2 reviewed" in out and "precision: 50%" in out and "acted on: 1" in out
    assert "false positive #2" in out and "known noise" in out


def test_stop_writes_the_stop_file(pilot):
    m, d = pilot
    assert m.main(["stop"]) == 0 and (d / "STOP").exists()
