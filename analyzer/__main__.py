"""python -m analyzer repository.sqlite [--until "2026-12-03 18:42"] [--json findings.json] [--html report.html]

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
    ap.add_argument("--json", help="also write findings as JSON to this file")
    ap.add_argument("--html", help="also write the HTML report to this file")
    a = ap.parse_args(argv)
    repo, findings = analyze_path(a.repo, a.until)
    print(to_text(repo, findings))
    if a.json:
        with open(a.json, "w") as fh:
            fh.write(to_json(repo, findings))
    if a.html:
        with open(a.html, "w") as fh:
            fh.write(to_html(repo, findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
