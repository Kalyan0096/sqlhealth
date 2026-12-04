"""Privacy scan of a repository: proves no literal or data value was stored (M8).

    python -m collector.scan repository.sqlite [--canaries lab/canaries.txt] [--extra findings.json]

1. Field check: every column of every table must be classified in collector.fields, and
   every stored value must fit its kind (see fields.py). SQL text may hold no literal other
   than '?', no comment and no digit-led token.
2. Canary check (lab): the raw bytes of the database file (free pages and journal
   included) and any --extra files are searched for each canary value, in UTF-8 and UTF-16.
   The lab runs queries that carry these canaries as literals, so any hit means a leak path.

A finding never prints the offending value (that would copy the leak into the report): only
where it is and why. Exit code 1 if anything is found.
"""
import argparse
import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

from .fields import FIELDS
from .privacy import _APP_FAMILIES

_TIME = re.compile(r"^\d{4}-\d\d-\d\d([ T]\d\d:\d\d(:\d\d(\.\d+)?)?)?(\+00:00|Z)?$")
_HEX = re.compile(r"^(0x)?[0-9A-Fa-f]*$")
_VERSION = re.compile(r"^\d+(\.\d+)*$")
_ENUM = re.compile(r"^[\w ,:;()./+\-#&<>=%]{0,300}$")
_SETTING = re.compile(r"^[\w .,:;\-+/()]{0,300}$")
_APP = re.compile(r"^app:[0-9a-f]{10}$")
_ERROR_HEAD = re.compile(r"^error \d+: ")
_DIGIT_TOKEN = re.compile(r"(?<![\w@#$])\d")
_KEY_HASH = re.compile(r"\([0-9A-Fa-f:]{6,}\)")


def _strip_brackets(s):
    """Remove [identifiers] (with ]] escapes) so their contents are not mistaken for literals."""
    return re.sub(r"\[(?:[^\]]|\]\])*\]", "[]", s)


def check_sql(s):
    """Problems in a redacted SQL text, or [] if clean."""
    s = _strip_brackets(s)
    problems = []
    if "[" in s.replace("[]", "").replace("[?", ""):
        problems.append("unterminated identifier")
    for m in re.finditer(r"'(?:[^']|'')*'?", s):
        if m.group(0) != "'?'":
            problems.append("string literal")
            break
    for m in re.finditer(r'"(?:[^"]|"")*"?', s):
        if m.group(0) != '"?"':
            problems.append("double-quoted text")
            break
    if "--" in s or "/*" in s:
        problems.append("comment")
    if _DIGIT_TOKEN.search(s):
        problems.append("number literal")
    return problems


def _json_strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _json_strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _json_strings(x)


def check_value(kind, v):
    """Problems with one stored value of the given kind ([] = fine)."""
    if v is None or kind == "config":
        return []
    if kind == "number":
        if isinstance(v, (int, float)):
            return []
        try:
            float(v)
            return []
        except (TypeError, ValueError):
            return ["not a number"]
    if not isinstance(v, str):
        return [] if isinstance(v, (int, float)) and kind in ("enum", "setting", "version") else ["unexpected type"]
    if kind == "sql":
        return check_sql(v)
    if kind == "error":
        return check_sql(_ERROR_HEAD.sub("", v))
    if kind == "time":
        return [] if _TIME.match(v) else ["not a timestamp"]
    if kind == "hex":
        return [] if _HEX.match(v) else ["not hex"]
    if kind == "version":
        return [] if _VERSION.match(v) else ["not a version"]
    if kind == "enum":
        return [] if _ENUM.match(v) else ["not a plain enum value"]
    if kind == "setting":
        return [] if _SETTING.match(v) else ["not a plain setting value"]
    if kind == "app":
        return [] if v in _APP_FAMILIES or _APP.match(v) else ["unredacted program name"]
    if kind == "lock":
        p = []
        if _KEY_HASH.search(v):
            p.append("key hash")
        if v.lstrip().upper().startswith("APPLICATION") and re.search(r"\[(?!\?\])", v):
            p.append("application lock name")
        return p
    if kind in ("ident", "ops"):
        return ["quote in identifier"] if ("'" in v or '"' in v) else []
    if kind == "audit":
        try:
            strings = list(_json_strings(json.loads(v)))
        except ValueError:
            return ["not JSON"]
        return ["quote in audit entry"] if any("'" in x or '"' in x for x in strings) else []
    if kind == "json":
        try:
            strings = list(_json_strings(json.loads(v)))
        except ValueError:
            return ["not JSON"]
        return ["quote in JSON string"] if any("'" in x or '"' in x for x in strings) else []
    return [f"unknown kind {kind}"]


def scan_fields(db):
    findings, checked = [], Counter()
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    for t in sorted(tables):
        policy = FIELDS.get(t)
        cols = [r[1] for r in db.execute(f'PRAGMA table_info("{t}")')]
        if policy is None:
            findings.append((t, "*", "-", "table not classified in collector/fields.py"))
            continue
        for c in cols:
            kind = policy.get(c)
            if kind is None:
                findings.append((t, c, "-", "column not classified in collector/fields.py"))
                continue
            bad = Counter()
            first = {}
            for rowid, v in db.execute(f'SELECT rowid, "{c}" FROM "{t}" WHERE "{c}" IS NOT NULL'):
                checked[kind] += 1
                for p in check_value(kind, v):
                    bad[p] += 1
                    first.setdefault(p, rowid)
            for p, n in bad.items():
                findings.append((t, c, kind, f"{p}: {n} value(s), first at rowid {first[p]}"))
    return findings, checked


def load_canaries(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def scan_bytes(paths, canaries):
    """(file, canary index) for every canary found in the raw bytes of the files."""
    hits = []
    for p in paths:
        if not Path(p).exists():
            continue
        data = Path(p).read_bytes()
        low = data.lower()
        for i, c in enumerate(canaries):
            forms = {c.encode("utf-8"), c.encode("utf-16-le"), c.encode("utf-16-be")}
            if any(f in data or f.lower() in low for f in forms):
                hits.append((Path(p).name, i + 1))
    return hits


def scan(repo, canaries_file=None, extra=(), out=print):
    db = sqlite3.connect(f"file:{repo}?mode=ro", uri=True)
    findings, checked = scan_fields(db)
    db.close()
    out(f"Privacy scan: {repo}")
    out(f"  field check: {sum(checked.values()):,} values in {len(FIELDS)} classified tables "
        f"({', '.join(f'{k} {n:,}' for k, n in sorted(checked.items()))})")
    hits = []
    if canaries_file:
        canaries = load_canaries(canaries_file)
        files = [repo, f"{repo}-wal", f"{repo}-journal", *extra]
        hits = scan_bytes(files, canaries)
        out(f"  canary check: {len(canaries)} canaries searched in the raw bytes of "
            f"{', '.join(Path(f).name for f in files if Path(f).exists())}")
    for t, c, kind, why in findings:
        out(f"  FINDING {t}.{c} [{kind}]: {why}")
    for name, i in hits:
        out(f"  FINDING canary #{i} found in {name}")
    ok = not findings and not hits
    out(f"  result: {'PASS' if ok else 'FAIL'} ({len(findings)} field finding(s), {len(hits)} canary hit(s))")
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo")
    ap.add_argument("--canaries", help="file with one canary value per line")
    ap.add_argument("--extra", nargs="*", default=[], help="more files to search for canaries")
    a = ap.parse_args(argv)
    return 0 if scan(a.repo, a.canaries, a.extra) else 1


if __name__ == "__main__":
    sys.exit(main())
