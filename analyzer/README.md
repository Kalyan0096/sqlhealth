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
| 1 | Plan regression | A query's new plan (or an existing plan) costs ≥3x its baseline per call, and at least +1,000 reads or +5 ms. Baseline = earlier Query Store intervals (7 days max), compared per interval. | Plan ids, shapes, before → after reads/ms, extra seconds per hour, and the cause if one is found (dropped index, stats gone stale, code deployed). |
| 2 | Parameter sniffing | Rule 1 found a **new plan shape** for a parameterized query and **nothing explains it**: no index dropped, no stats crossed the threshold, no code change. | Compile time of the new plan, the index the old plan used still exists, covering-index suggestion as a symptom. Fix: force the old plan now; OPTIMIZE FOR / RECOMPILE / compat 160 PSP later. |
| 3 | Stale statistics | `modification_counter` ≥ `min(500 + 20%, √(1000·rows))` **and** SQL Server won't fix it itself (NORECOMPUTE or AUTO_UPDATE_STATISTICS off), or a regression points at the table. Stats that auto-update will refresh on next use are not reported. | Per stats object: last update, counter growth, threshold, NORECOMPUTE; queries that regressed on that table. |
| 4 | Missing index | A missing-index suggestion with no index leading on the same column. Says so when such an index was just dropped and gives the CREATE INDEX. INCLUDE-only ("covering") suggestions are low and folded into rule 2 when a plan change caused them. | Seeks/scans that wanted it, impact, the schema change. |
| 5 | Implicit conversion | A plan carries `PlanAffectingConvert ConvertIssue="Seek Plan"` on a column and the query costs ≥1,000 reads or ≥5 ms per call. | Column and target type (from the plan; identifiers only), the parameter declaration, and the same statement sent with matching types if the app also sends that. |
| 6 | Blocking | A captured blocking chain with a wait ≥5 s. Snapshots with the same head blocker are one episode. | Head blocker status, open transactions, program, current statement (redacted), the locked table (object id resolved), blocked procs, Query Store lock waits. |
| 7 | tempdb spill | A query writes ≥1 MB of tempdb per call (Query Store `avg_tempdb_space_used`). New when it didn't before. | tempdb MB and memory used per call before/after, the memory operator (Sort, Top N Sort, Hash Match), whether the plan stayed the same. |
| 8 | Index hygiene | Duplicate or left-prefix indexes; write-only indexes (≥500 writes, 0 reads); fragmentation ≥30% on ≥1,000 pages (`dm_db_index_physical_stats` LIMITED, every 15 min). New when the index was created, or crossed the threshold, in the window. | Keys, reads/writes, creation time, fragmentation and page count before/after. |
| 9 | Wait-stat shift | A wait category adds ≥5 s of waiting per minute and is ≥5x its healthy p95. Benign waits ignored; counters diffed; a counter going down is a restart. | Peak vs baseline, top wait types, and what it starts with: blocking for Lock; plan regressions, spills, conversions, config or deploys for the rest. |
| 10 | Configuration change | Any `sys.configurations`, database-scoped configuration or key database option (compat level, auto stats, RCSI, Query Store state …) changes between snapshots. Standing checks: max server memory not set, cost threshold 5, MAXDOP 0 on >8 CPUs, Query Store not READ_WRITE. | Old → new, when, share of RAM for memory settings, and the statement to undo it. |
| 11 | Schema change / deploy | A procedure/function/view/trigger's **code hash** changes, an object is created or dropped, a table is altered, or an index appears or disappears. For code changes it compares the module's per-call cost before and after (an ALTER gives statements new query_ids, so rule 1 can't). | The change and its time, before/after cost and plan shapes, and links to findings on the same objects that start with it. |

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

All in `rules.T` and `rules2.T2`. They are deliberately generic (not tuned to the lab): ratio 3x, +1,000 reads or +5 ms per call, 50 baseline executions, 20 new executions, 5 s blocking, 5 s/min wait shift at 5x p95.

## Plain-English explanations (M10)

```bash
./lab/get_model.sh                       # once: Qwen3-4B-Instruct-2507 Q4_K_M (~2.5 GB, Apache 2.0); prints the path
pip install llama-cpp-python             # on a Mac this builds with Metal (needs Xcode command line tools)
python -m analyzer repository.sqlite --explain --model <path> --html report.html
python -m analyzer.explain eval repository.sqlite --model <path> --report 15_explain.txt
```

The model runs in-process (no server, no port, no network). It rewrites the facts of one
finding at a time into what happened / why it matters / what to do. `explain.check()`
rejects any answer that adds a number, time, object name, cause, T-SQL command or risky
action (restart, drop, shrink, ...) that the facts do not contain, or gets the
active/resolved state or severity wrong. A rejected answer gets one retry with the reasons;
then the template text (built only from the facts) is used. Without a model, `--explain`
uses the template for every finding.

`eval` reports how often the model's answer was accepted first time, after a retry, or
replaced, confirms 0 contradictions in the final output, and checks that the checker
rejects four deliberately wrong versions of every answer. The "Explainer eval" workflow
runs it on a committed lab run under strace.
