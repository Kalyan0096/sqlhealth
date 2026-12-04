"""Render findings as a plain-text report (for people) or JSON (for the UI / scoring)."""
import html
import json
import textwrap
from collections import Counter

from .data import fmt

WRAP = 110


def to_dict(f):
    return dict(key=f.key, rule_id=f.rule_id, rule=f.rule, severity=f.severity, status=f.status,
                active=f.active, first_seen=fmt(f.first_seen), last_seen=fmt(f.last_seen), object=f.object,
                objects=sorted(f.objects), title=f.title, evidence=f.evidence,
                recommendation=f.recommendation, related=f.related,
                data={k: v for k, v in f.data.items() if isinstance(v, (str, int, float, bool, list, type(None)))})


def to_json(repo, findings, explanations=None):
    ex = explanations or {}
    return json.dumps(dict(repository=str(repo.path), window_start=fmt(repo.start), window_end=fmt(repo.end),
                           snapshots=len(repo.snap_ids),
                           findings=[dict(to_dict(f), **({"explanation": ex[f.key]} if f.key in ex else {}))
                                     for f in findings]), indent=2)


def _wrap(text, first, rest):
    return textwrap.fill(text, WRAP, initial_indent=first, subsequent_indent=rest)


def to_text(repo, findings, explanations=None):
    ex = explanations or {}
    keys = {f.key: i + 1 for i, f in enumerate(findings)}
    new = [f for f in findings if f.status == "new"]
    standing = [f for f in findings if f.status == "standing"]
    lines = [f"SQL Health Intelligence: findings for {repo.path}",
             f"Window {fmt(repo.start)} to {fmt(repo.end)} UTC, {len(repo.snap_ids)} snapshots. "
             f"{len(new)} new finding(s), {len(standing)} standing.", ""]
    if not findings:
        lines.append("No findings.")

    def block(title, items):
        if not items:
            return
        lines.append(f"===== {title}")
        for f in items:
            n = keys[f.key]
            state = "" if f.active else " (no longer active)"
            lines.append("")
            lines.append(_wrap(f"#{n} [{f.severity.upper()}] Rule {f.rule_id} {f.rule}: {f.title}{state}", "", "    "))
            lines.append(f"    first seen {fmt(f.first_seen)}, last seen {fmt(f.last_seen)}")
            if f.key in ex:
                e = ex[f.key]
                lines.append(_wrap(f"In plain English ({'local model' if e['source'] == 'model' else 'template'}): "
                                   + " ".join(e["text"][k] for k in ("what_happened", "why_it_matters", "what_to_do")),
                                   "    * ", "      "))
            for e in f.evidence:
                lines.append(_wrap(e, "    - ", "      "))
            for r in f.recommendation:
                lines.append(_wrap(r, "    > ", "      "))
            if f.related:
                lines.append("    related: " + ", ".join(f"#{keys[k]}" for k in f.related if k in keys))
        lines.append("")

    block("What changed (new in this window)", new)
    block("Standing issues (already present at the start of the window)", standing)
    return "\n".join(lines)


# ------------------------------------------------------------------ HTML (M7 report)
_CSS = """
body{font:14px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1d2330;max-width:1000px;margin:32px auto;padding:0 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;border-bottom:1px solid #e3e6ec;padding-bottom:4px}
.sub{color:#5b6475}.tiles{display:flex;gap:12px;margin:16px 0}.tile{flex:1;border:1px solid #e3e6ec;border-radius:6px;padding:10px 12px}
.tile b{display:block;font-size:22px}.f{border:1px solid #e3e6ec;border-radius:6px;padding:12px 14px;margin:10px 0}
.f:target{outline:2px solid #3b6fd4}.hd{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}.t{font-weight:600}
.sev{font-size:11px;font-weight:700;border-radius:4px;padding:1px 7px;text-transform:uppercase}
.high{background:#fde8e8;color:#a3201b}.medium{background:#fff1dc;color:#8a4b00}.low{background:#eef1f6;color:#3d4657}
.rule{font-size:12px;color:#5b6475}.meta{font-size:12px;color:#5b6475;margin:2px 0 6px}
ul{margin:4px 0 4px 18px;padding:0}li{margin:2px 0}.rec li{list-style:'→ '}.rel a{margin-right:6px}
details summary{cursor:pointer;color:#3b6fd4;margin:8px 0}
.plain{background:#f3f7ff;border-left:3px solid #3b6fd4;padding:6px 10px;margin:6px 0 8px}.plain p{margin:2px 0;white-space:pre-line}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #e3e6ec;padding:5px 8px;text-align:left}th{background:#f5f7fa}
"""


def to_html(repo, findings, explanations=None):
    e = html.escape
    ex = explanations or {}
    num = {f.key: i + 1 for i, f in enumerate(findings)}
    new = [f for f in findings if f.status == "new"]
    standing = [f for f in findings if f.status == "standing"]
    linked = {k for f in new for k in f.related}

    def card(f):
        n = num[f.key]
        ev = "".join(f"<li>{e(x)}</li>" for x in f.evidence)
        rec = "".join(f"<li>{e(x)}</li>" for x in f.recommendation)
        rel = " ".join(f'<a href="#f{num[k]}">#{num[k]}</a>' for k in f.related if k in num)
        state = "" if f.active else " · no longer active"
        plain = ""
        if f.key in ex:
            x = ex[f.key]
            src = "local model" if x["source"] == "model" else "template (no model)"
            plain = ('<div class="plain">' + "".join(f"<p><b>{lab}</b> {e(x['text'][k])}</p>" for lab, k in
                     [("What happened:", "what_happened"), ("Why it matters:", "why_it_matters"),
                      ("What to do:", "what_to_do")]) + f'<div class="rule">In plain English · {src} · checked '
                     'against the rule\'s facts</div></div>')
        return (f'<div class="f" id="f{n}"><div class="hd"><span class="sev {e(f.severity)}">{e(f.severity)}</span>'
                f'<span class="t">#{n} {e(f.title)}</span></div>'
                f'<div class="meta">Rule {f.rule_id} {e(f.rule)} · first seen {e(fmt(f.first_seen))} · '
                f'last seen {e(fmt(f.last_seen))}{state}</div>' + plain
                + (f"<ul>{ev}</ul>" if ev else "") + (f'<ul class="rec">{rec}</ul>' if rec else "")
                + (f'<div class="rel rule">Related: {rel}</div>' if rel else "") + "</div>")

    sev = Counter(f.severity for f in new)
    rules = Counter((f.rule_id, f.rule) for f in findings)
    rule_rows = "".join(f"<tr><td>{rid}</td><td>{e(name)}</td><td>{n}</td></tr>" for (rid, name), n in sorted(rules.items()))
    tiles = "".join(f'<div class="tile"><span class="sub">{label}</span><b>{v}</b></div>' for label, v in
                    [("New findings", len(new)), ("High", sev["high"]), ("Medium", sev["medium"]),
                     ("Low", sev["low"]), ("Standing", len(standing))])
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>SQL Health Intelligence findings</title>
<style>{_CSS}</style></head><body>
<h1>SQL Health Intelligence: findings</h1>
<div class="sub">{e(str(repo.path))} · window {e(fmt(repo.start))} to {e(fmt(repo.end))} UTC · {len(repo.snap_ids)} snapshots ·
built locally from the repository; nothing was sent anywhere.</div>
<div class="tiles">{tiles}</div>
<h2>What changed (new in this window)</h2>
{"".join(card(f) for f in new) or "<p>Nothing new in this window.</p>"}
<h2>Standing issues (already present at the start of the window)</h2>
<details><summary>{len(standing)} standing issue(s)</summary>{"".join(card(f) for f in standing)}</details>
<h2>Rules that fired</h2><table><tr><th>Rule</th><th>Name</th><th>Findings</th></tr>{rule_rows}</table>
</body></html>"""
