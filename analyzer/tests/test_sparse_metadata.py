"""Metadata collected every few minutes (SHI_META_EVERY_MIN) must not change the findings.

Simulated by thinning a committed lab repository: index, statistics, partition and object
rows are kept only every N snapshots, at every possible offset."""
import shutil
import sqlite3
from pathlib import Path

import pytest

from analyzer import analyze_path, score
from collector import manifest

RUN = Path("results/47311075914/repository.sqlite")


def thin(src, dst, n, offset):
    shutil.copy(src, dst)
    db = sqlite3.connect(dst)
    ids = [r[0] for r in db.execute("SELECT snapshot_id FROM snapshots ORDER BY snapshot_id")]
    drop = [i for i in ids if i not in {ids[0]} | set(ids[offset::n])]   # the first snapshot always collects
    for t in manifest.META_QUERIES:
        db.executemany(f'DELETE FROM "{t}" WHERE snapshot_id = ?', [(i,) for i in drop])
        db.executemany("DELETE FROM query_runs WHERE snapshot_id = ? AND query_name = ?", [(i, t) for i in drop])
    db.commit()
    db.close()
    return dst


def titles(path):
    return {f.key: (f.status, f.title) for f in analyze_path(str(path))[1]}


@pytest.mark.parametrize("offset", range(manifest.META_EVERY_MAX))
def test_gate2_holds_with_metadata_every_5_minutes(tmp_path, offset):
    p = thin(RUN, tmp_path / "thin.sqlite", manifest.META_EVERY_MAX, offset)
    assert score.score(str(p), out=lambda *_: None)
    assert titles(p).keys() == titles(RUN).keys()          # same findings, not just the scored ones


def test_last_collected_is_the_latest_collection_not_the_last_snapshot(tmp_path):
    from analyzer.data import Repo
    p = thin(RUN, tmp_path / "thin.sqlite", 5, 1)
    r = Repo(str(p))
    lc = r.last_collected("indexes", "WideWorldImporters")
    assert lc in {row["snapshot_id"] for row in r.rows("indexes")} and lc <= r.snap_ids[-1]
    assert r.last_collected("no_such_table", "x") == r.snap_ids[-1]     # fallback
