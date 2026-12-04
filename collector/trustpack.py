"""Trust pack (M9): what the collector stores, and proof of what it did.

    python -m collector.trustpack manifest > docs/field_manifest.md
    python -m collector.trustpack build repository.sqlite --probe 06_collector_probe.txt \
        --scan 11_privacy_scan.txt --egress 12_egress.txt --html trust_pack.html --pdf trust_pack.pdf

The trust pack is built only from the repository and the evidence files next to it, on the
customer's machine. Each verdict says where its evidence comes from and how to re-check it.
"""
import argparse
import datetime as dt
import html
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

from . import audit, fields, manifest, scan

KIND_TEXT = {
    "sql": "SQL text with every literal replaced by ? and comments removed (strings, numbers, money, hex, dates, double-quoted text)",
    "ident": "SQL Server object names: database, schema, table, index, statistics, column and parameter names",
    "enum": "a value from a fixed vocabulary: wait types, states, *_desc columns, warning names",
    "hex": "a hash or binary id (query hash, plan hash, SHA-256 of an object definition), never a row value",
    "time": "a UTC timestamp",
    "number": "a count, duration, size, id, percentage or 0/1 flag",
    "version": "a product, engine or collector version",
    "json": "JSON whose strings are object names or enum values (missing-index columns, implicit conversions)",
    "ops": "a plan's operator chain: operator(schema.table.index) > ...",
    "setting": "a server or database configuration value",
    "lock": "a lock resource made of database/object/page ids; key hashes and application lock names removed",
    "app": "the client program family (SSMS, SQLCMD, SqlClient...) or app:<hash> for anything else",
    "error": "error number and wording; quoted parts and numbers replaced by ?",
    "config": "set by whoever runs the collector: snapshot label, the collector's own login, database list",
    "audit": "audit entry: names, counts, hashes and the server endpoint (see collector/audit.py)",
}

NEVER = [
    "Rows of any user table. The collector login has no SELECT on user data and the probe proves every table is denied.",
    "Literal values in SQL text: strings, numbers, money, binary, dates, double-quoted text and comments.",
    "Parameter values. Plans are parsed in memory and only their shape is kept; the plan XML is discarded.",
    "Object definitions (procedure, view, function, trigger code). Only a SHA-256 of each is kept, to detect deploys.",
    "Login names and host names of other sessions. Program names are reduced to a client family or a hash.",
    "Filter definitions of filtered indexes and statistics (they contain literals): only a has_filter flag.",
    "Key hashes from lock resources (derived from key values) and application lock names.",
]


def _sources(sql):
    return sorted(set(re.findall(r"\bsys\.(?:dm_\w+|\w+)", sql, re.I)), key=str.lower)


def field_manifest_md():
    from .snapshot import VERSION
    queries = {q.name: q for q in manifest.QUERIES}
    out = ["# Field manifest", "",
           f"Generated from `collector/fields.py` and `collector/manifest.py` (collector {VERSION}). "
           "Do not edit by hand: `python -m collector.trustpack manifest > docs/field_manifest.md`.", "",
           "This is everything the collector writes to its local SQLite repository. Every column of every "
           "table is listed with the kind of value it holds; `python -m collector.scan` checks each stored "
           "value against its kind and fails on any column that is not listed here.", "",
           "## Never stored", ""] + [f"- {x}" for x in NEVER] + [""]
    for t, cols in fields.NEVER_STORED.items():
        for c, why in cols.items():
            out.append(f"- `{t}.{c}` is read from SQL Server but never written: {why}.")
    out += ["", "## Kinds of value", "", "| Kind | What it can contain |", "|---|---|"]
    out += [f"| `{k}` | {v} |" for k, v in KIND_TEXT.items()]
    out += ["", "## Tables", ""]
    for t, cols in fields.FIELDS.items():
        if t == "sqlite_sequence":
            continue
        q = queries.get(t)
        out.append(f"### `{t}`")
        out.append("")
        out.append(fields.TABLE_PURPOSE.get(t, ""))
        out.append("")
        if q:
            freq = (f"every {q.every_minutes} min" if q.every_minutes else
                    f"every snapshot, or every SHI_META_EVERY_MIN minutes (at most {manifest.META_EVERY_MAX})"
                    if q.meta else "every snapshot")
            how = "upsert (latest version of each row)" if q.key else "one copy per snapshot"
            src = ", ".join(f"`{s}`" for s in _sources(q.sql)) or "-"
            out.append(f"Source: {src}. Scope: {q.scope}. Collected {freq}; {how}."
                       + (f" Privacy transform: `{q.transform}`." if q.transform else ""))
        else:
            out.append("Written by the collector itself (not read from SQL Server).")
        out += ["", "| Column | Kind |", "|---|---|"]
        out += [f"| `{c}` | `{k}` |" for c, k in cols.items()]
        out.append("")
    return "\n".join(out).rstrip()


# ------------------------------------------------------------------ evidence
def _read(path):
    return Path(path).read_text(encoding="utf-8", errors="replace") if path and Path(path).exists() else None


def _verdict_from_file(text, pass_re, fail_re=r"\bFAIL\b"):
    if text is None:
        return "NOT RUN"
    if re.search(fail_re, text):
        return "FAIL"
    return "PASS" if re.search(pass_re, text) else "FAIL"


def gather(repo, probe=None, scan_file=None, egress_file=None):
    db = sqlite3.connect(f"file:{repo}?mode=ro", uri=True)
    snaps = db.execute("SELECT MIN(started_at_utc), MAX(started_at_utc), COUNT(*), MAX(collector_version), "
                       "MAX(product_version), MAX(databases), MAX(login_name) FROM snapshots").fetchone()
    av = audit.verify(db)
    audit_text, audit_ok = audit.format_verify(av)
    findings, checked = scan.scan_fields(db)
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    db.close()
    probe_t, scan_t, egress_t = _read(probe), _read(scan_file), _read(egress_file)
    field_text = "\n".join([f"Field check (re-run now on {Path(repo).name}): {sum(checked.values()):,} values "
                            f"in {len(tables)} tables, {len(findings)} finding(s)"]
                           + [f"  FINDING {t}.{c} [{k}]: {w}" for t, c, k, w in findings])
    canary = [l for l in (scan_t or "").splitlines() if "canary" in l or "result:" in l]
    checks = [
        ("Least privilege", "The collector login cannot read, write or execute anything in the user databases, "
         "and refuses to run with more privilege.",
         _verdict_from_file(probe_t, r"RESULT: PASS", r"RESULT: FAIL|^\s*LEAK"), probe_t,
         "python -m collector.snapshot probe"),
        ("Only listed statements", "Every statement sent to SQL Server is one of the queries in manifest.py "
         "(matched by SHA-256), and the manifest in use matches this collector's.",
         "PASS" if av["entries"] and not av["unlisted"] and av["manifest_matches"] and not av["guard_failures"] else "FAIL",
         audit_text, "python -m collector.audit verify repository.sqlite"),
        ("Audit log intact", "The hash chain over every collector run and snapshot is unbroken.",
         "PASS" if av["intact"] else "FAIL", f"last hash {av['last_hash']}",
         "python -m collector.audit verify repository.sqlite"),
        ("No literals or values stored", "Every stored value fits its declared kind (field manifest); "
         "in the lab, canary values sent as literals are absent from the raw database bytes.",
         "PASS" if not findings and _verdict_from_file(scan_t, r"result: PASS") != "FAIL" else "FAIL",
         field_text + ("\n" + "\n".join(canary) if canary else ""),
         "python -m collector.scan repository.sqlite"),
        ("No egress", "No network import except the SQL Server driver; outside connections are refused; "
         "a kernel trace sees connections to the SQL Server endpoint only.",
         _verdict_from_file(egress_t, r"result: PASS", r"result: FAIL|NOT ALLOWED|OUTSIDE THE ALLOW LIST"),
         egress_t, "python -m collector.egress selftest"),
    ]
    env = dict(repository=Path(repo).name, window=f"{snaps[0]} to {snaps[1]} UTC", snapshots=snaps[2],
               collector=snaps[3], sql_server=snaps[4], databases=snaps[5], login=snaps[6],
               code_fingerprint=(av["code_fingerprints"] or ["-"])[-1],
               manifest_fingerprint=audit.manifest_fingerprint(), audit_last_hash=av["last_hash"] or "-",
               stored_by_kind=", ".join(f"{k} {n:,}" for k, n in sorted(checked.items())),
               generated=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    return env, checks


# ------------------------------------------------------------------ HTML
CSS = """
body{font:14px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1d2330;max-width:960px;margin:32px auto;padding:0 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;border-bottom:1px solid #e3e6ec;padding-bottom:4px}
.sub{color:#5b6475;margin:0 0 20px}table{border-collapse:collapse;width:100%;margin:8px 0}
td,th{border-bottom:1px solid #e3e6ec;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f5f7fa;font-weight:600}
.v{font-weight:700;border-radius:4px;padding:2px 8px;font-size:12px;white-space:nowrap}
.PASS{background:#e3f5e9;color:#17663a}.FAIL{background:#fde8e8;color:#a3201b}.NOT{background:#f0f1f4;color:#5b6475}
pre{background:#f5f7fa;border:1px solid #e3e6ec;border-radius:4px;padding:10px;font-size:12px;overflow:auto;white-space:pre-wrap}
code{font-size:12px}.k{color:#5b6475;width:220px}
"""


def _badge(v):
    return f'<span class="v {v.split()[0]}">{html.escape(v)}</span>'


def to_html(env, checks):
    e = html.escape
    ok = all(c[2] == "PASS" for c in checks)
    rows = "".join(f"<tr><td><b>{e(n)}</b><br><span class=sub>{e(d)}</span></td><td>{_badge(v)}</td>"
                   f"<td><code>{e(cmd)}</code></td></tr>" for n, d, v, _, cmd in checks)
    details = "".join(f"<h3>{e(n)} {_badge(v)}</h3><pre>{e(t or 'No evidence file supplied.')}</pre>"
                      for n, _, v, t, _ in checks)
    envrows = "".join(f"<tr><td class=k>{e(k.replace('_', ' '))}</td><td><code>{e(str(v))}</code></td></tr>"
                      for k, v in env.items())
    never = "".join(f"<li>{e(x)}</li>" for x in NEVER)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Trust pack</title><style>{CSS}</style></head><body>
<h1>SQL Health Intelligence: trust pack</h1>
<p class=sub>Proof of what the collector did and stored. Built on this machine from {e(env['repository'])} at {e(env['generated'])}.</p>
<h2>Verdict {_badge('PASS' if ok else 'FAIL')}</h2>
<table><tr><th>Check</th><th>Result</th><th>Re-check it yourself</th></tr>{rows}</table>
<h2>Never stored</h2><ul>{never}</ul>
<p>The full list of stored fields is in <code>docs/field_manifest.md</code>.</p>
<h2>Environment and fingerprints</h2><table>{envrows}</table>
<p class=sub>Write down the audit last hash: any later change to the history before it breaks the chain.</p>
<h2>Evidence</h2>{details}
</body></html>"""


# ------------------------------------------------------------------ PDF
def to_pdf(env, checks, path):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer,
                                    Table, TableStyle)
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=12.5)
    small = ParagraphStyle("s", parent=body, fontSize=8.5, leading=11, textColor=colors.HexColor("#5b6475"))
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=18, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=4)
    mono = ParagraphStyle("m", fontName="Courier", fontSize=7, leading=8.6)
    e = html.escape
    color = {"PASS": "#17663a", "FAIL": "#a3201b"}
    ok = all(c[2] == "PASS" for c in checks)

    story = [Paragraph("SQL Health Intelligence: proof of no egress", h1),
             Paragraph(f"Trust pack built on this machine from {e(env['repository'])} at {e(env['generated'])}.", small),
             Spacer(1, 6),
             Paragraph(f'<b>Overall verdict: <font color="{color["PASS" if ok else "FAIL"]}">'
                       f'{"PASS" if ok else "FAIL"}</font></b>', body), Spacer(1, 4)]
    data = [[Paragraph("<b>Check</b>", body), Paragraph("<b>Result</b>", body), Paragraph("<b>Re-check</b>", body)]]
    for n, d, v, _, cmd in checks:
        data.append([Paragraph(f"<b>{e(n)}</b><br/>{e(d)}", body),
                     Paragraph(f'<font color="{color.get(v, "#5b6475")}"><b>{e(v)}</b></font>', body),
                     Paragraph(f'<font name="Courier" size="7.5">{e(cmd)}</font>', body)])
    t = Table(data, colWidths=[100 * mm, 18 * mm, 57 * mm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#e3e6ec")),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f5f7fa"))]))
    story += [t, Paragraph("Never stored", h2)]
    story += [Paragraph(f"• {e(x)}", body) for x in NEVER]
    story += [Paragraph("Environment and fingerprints", h2)]
    envt = Table([[Paragraph(e(k.replace("_", " ")), small), Paragraph(f'<font name="Courier" size="7.5">{e(str(v))}</font>', body)]
                  for k, v in env.items()], colWidths=[40 * mm, 135 * mm])
    envt.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                              ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#e3e6ec"))]))
    story += [envt, Paragraph("Write down the audit last hash: any later change to the history before it breaks the chain.", small),
              Paragraph("Evidence", h2)]
    for n, _, v, text, _ in checks:
        story.append(KeepTogether([Paragraph(f'<b>{e(n)}</b> <font color="{color.get(v, "#5b6475")}">{e(v)}</font>', body)]))
        lines = (text or "No evidence file supplied.").splitlines()
        wrapped = []
        for line in lines:
            while len(line) > 118:
                wrapped.append(line[:118])
                line = "    " + line[118:]
            wrapped.append(line)
        story += [Preformatted("\n".join(wrapped), mono), Spacer(1, 6)]

    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 7.5)
        c.setFillColor(colors.HexColor("#5b6475"))
        c.drawString(18 * mm, 10 * mm, f"SQL Health Intelligence trust pack · audit last hash {env['audit_last_hash'][:16]}… · page {d.page}")
        c.restoreState()

    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=16 * mm, title="SQL Health Intelligence: proof of no egress").build(
        story, onFirstPage=footer, onLaterPages=footer)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m collector.trustpack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("manifest")
    b = sub.add_parser("build")
    b.add_argument("repo")
    for opt in ("--probe", "--scan", "--egress", "--html", "--pdf"):
        b.add_argument(opt)
    a = ap.parse_args(argv)
    if a.cmd == "manifest":
        print(field_manifest_md())
        return 0
    env, checks = gather(a.repo, a.probe, a.scan, a.egress)
    for n, _, v, _, _ in checks:
        print(f"  {n:<30} {v}")
    ok = all(c[2] == "PASS" for c in checks)
    print(f"  trust pack: {'PASS' if ok else 'FAIL'}")
    if a.html:
        Path(a.html).write_text(to_html(env, checks), encoding="utf-8")
    if a.pdf:
        try:
            to_pdf(env, checks, a.pdf)
        except ImportError:
            print("  PDF skipped: pip install reportlab")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
