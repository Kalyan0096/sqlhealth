# Analyzer (M5 rules engine)

Reads a collector repository (`repository.sqlite`) and produces findings with evidence and a fix. It never connects to SQL Server, so it can run on the DBA's laptop against a repository they chose to share.

```bash
python -m analyzer repository.sqlite                       # text report
python -m analyzer repository.sqlite --json findings.json  # + JSON for a UI
python -m analyzer repository.sqlite --until "2026-12-03 18:42"   # as the data looked then
python -m analyzer.score results/<run_id>/repository.sqlite        # Gate 2 score (lab runs only)
python -m pytest analyzer/tests -q
```

## Rules implemented (numbering from the 11-rule list)

| # | Rule | Fires when | Evidence it shows |
|---|---|---|---|
| 1 | Plan regression | A query's new plan (or an existing plan) costs ≥3x its baseline per call, and at least +1,000 reads or +5 ms. Baseline = earlier Query Store intervals (7 days max), compared per interval. | Plan ids, shapes, before → after reads/ms, extra seconds per hour, and the cause if one is found (dropped index, stats gone stale). |
| 2 | Parameter sniffing | Rule 1 found a **new plan shape** for a parameterized query and **nothing explains it**: no index dropped, no stats crossed the threshold on the tables it touches. | Compile time of the new plan, the index the old plan used still exists, covering-index suggestion as a symptom. Fix: force the old plan now; OPTIMIZE FOR / RECOMPILE / compat 160 PSP later. |
| 3 | Stale statistics | `modification_counter` ≥ the 2016+ auto-update threshold `min(500 + 20%, √(1000·rows))`. High when NORECOMPUTE is set or AUTO_UPDATE_STATISTICS is off. Stats never built (no STATS_DATE) are skipped. | Per stats object: last update, counter growth, threshold, NORECOMPUTE; queries that regressed on that table. |
| 4 | Missing index | A missing-index DMV suggestion with no existing index leading on the same column. If an index with that leading key was just dropped, it says so and gives the CREATE INDEX to put it back. Suggestions that only want extra INCLUDE columns are "covering" (low) and are folded into rule 2 when a plan change caused them. | Seeks/scans that wanted it, impact, the schema change. |
| 6 | Blocking | A captured blocking chain with a wait ≥5 s. Snapshots with the same head blocker are one episode. | Head blocker status, open transactions, program, current statement (redacted), blocked procs, Query Store lock waits. |
| 9 | Wait-stat shift | A wait category (Lock, Parallelism, CPU, Latch, Buffer IO, Log IO, Memory grant, …) adds ≥5 s of waiting per minute and is ≥5x its healthy p95. Benign/idle waits are ignored. Counters are diffed between snapshots; a counter that went down is a restart. | Peak rate vs baseline, top wait types, and the linked cause: Lock → the blocking episode; Parallelism/CPU/Latch → plan regressions that added scans or parallel plans. |

## New vs standing

A finding is **new** when it was not true at the first snapshot in the window, **standing** when it already was. New findings answer "what changed?"; standing ones are hygiene items (old stale stats, long-known index suggestions). Gate 2 scores only new findings.

## Gate 2 (lab)

`analyzer.score` checks, for every repository:
1. **Recall:** each injected fault triggers its expected rules on the right object (see `lab/README.md`).
2. **Precision:** every other new finding is linked to a matched one (a symptom of the same fault). Unlinked = false positive.
3. **Quiet baseline:** the same repository cut off just before the first injection gives zero new findings.

It also replays the data minute by minute after injection to report time to detect.

Replay note: Query Store tables are upserts, so their `snapshot_id` is the last snapshot that touched them. With `--until`, Query Store data is cut by interval end time instead (an interval counts only once it has ended).

## Thresholds

All in `rules.T`. They are deliberately generic (not tuned to the lab): ratio 3x, +1,000 reads or +5 ms per call, 50 baseline executions, 20 new executions, 5 s blocking, 5 s/min wait shift at 5x p95.
