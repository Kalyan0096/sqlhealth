"""python -m analyzer repository.sqlite [--since T | --hours N] [--until T] [--json findings.json] [--html report.html]

Reads a collector repository and prints the findings. Runs anywhere Python runs; never
connects to SQL Server.
"""
import argparse
import sys

from . import analyze_path
from .report import to_html, to_json, to_text


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m analyzer")
    ap.add_argument("repo", help="repository.sqlite written by the collector")
    ap.add_argument("--until", help="analyse the data as it was at this UTC time (YYYY-MM-DD HH:MM[:SS])")
    ap.add_argument("--since", help="start the window at this UTC time (default: the first snapshot)")
    ap.add_argument("--hours", type=float, help="analyse only the last N hours of snapshots")
    ap.add_argument("--json", help="also write findings as JSON to this file")
    ap.add_argument("--html", help="also write the HTML report to this file")
    ap.add_argument("--explain", action="store_true",
                    help="add plain-English explanations of new findings (local model if --model/SHI_MODEL, else template)")
    ap.add_argument("--model", help="GGUF model file for --explain (default: SHI_MODEL)")
    a = ap.parse_args(argv)
    repo, findings = analyze_path(a.repo, a.until, a.since, a.hours)
    ex = None
    if a.explain:
        from .explain import explain_all, load_model
        ex = explain_all(findings, load_model(a.model))
    print(to_text(repo, findings, ex))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(repo, findings, ex))
    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(repo, findings, ex))
    return 0


if __name__ == "__main__":
    sys.exit(main())
