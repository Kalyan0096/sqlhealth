"""Render findings as a plain-text report (for people) or JSON (for the UI / scoring)."""
import json
import textwrap

from .data import fmt

WRAP = 110


def to_dict(f):
    return dict(key=f.key, rule_id=f.rule_id, rule=f.rule, severity=f.severity, status=f.status,
                active=f.active, first_seen=fmt(f.first_seen), last_seen=fmt(f.last_seen), object=f.object,
                objects=sorted(f.objects), title=f.title, evidence=f.evidence,
                recommendation=f.recommendation, related=f.related,
                data={k: v for k, v in f.data.items() if isinstance(v, (str, int, float, bool, list, type(None)))})


def to_json(repo, findings):
    return json.dumps(dict(repository=str(repo.path), window_start=fmt(repo.start), window_end=fmt(repo.end),
                           snapshots=len(repo.snap_ids), findings=[to_dict(f) for f in findings]), indent=2)


def _wrap(text, first, rest):
    return textwrap.fill(text, WRAP, initial_indent=first, subsequent_indent=rest)


def to_text(repo, findings):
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
