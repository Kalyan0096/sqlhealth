# SQL Health Intelligence: Build Blueprint v1

7 phases, 14 milestones. Each milestone ends with something you can run and check, so you
always know whether it works before moving on.

## Phase 0: Validate demand (weeks 1-2)
- **M1:** Interview script and a list of 10-15 DBAs and security leads, with the questions that test the gaps.
- **M2:** Gate 1 decision. Do at least 5 say they would run a pilot, and can at least 2 name who owns the budget? If not, stop or change direction before building anything big.

## Phase 1: Lab, collector and repository (weeks 2-5)
- **M3:** Test lab. SQL Server 2022 Developer, WideWorldImporters, generated workload, and fault-injection scripts (drop index, stale stats, parameter sniffing, blocking) so there are always known problems to find.
- **M4:** Read-only collector login and a snapshot script that stores Query Store and DMV data in the repository. Done when it runs on a schedule and never reads a user table.
- **M5:** Baselines and regression detection. Done when it flags the injected faults.

## Phase 2: Rules engine (weeks 5-9)
- **M6:** Rules 1-3: plan regression, parameter sniffing, stale statistics, with evidence output.
- **M7:** Rules 4-11 and the first HTML report. Gate 2: catches at least 9 of 10 injected faults.

## Phase 3: Sanitizer and trust pack (weeks 8-11)
- **M8:** Sanitizer that strips literals from query text and plans, with a test set of tricky queries. Done when a scan finds zero literals in stored data.
- **M9:** Field manifest, audit log, egress self-test and the proof-of-no-egress PDF.

## Phase 4: Local LLM explainer (weeks 10-13)
- **M10:** Local model turns structured findings into plain English, with a fallback when no model is installed. Done when the output never contradicts the rules' findings.

## Phase 5: Pilot (weeks 12-16)
- **M11:** Pilot on 2-3 real non-production estates. Measure time to diagnosis, false positives and what the DBAs actually change.
- **M12:** Gate 3. Are 2 pilots completed, and does at least 1 customer agree to pay?

## Phase 6: Package and harden (weeks 16-18)
- **M13:** Installer, documentation and a support matrix.
- **M14:** Decision on what comes next: second engine, PostgreSQL, or deeper SQL Server features.

## How each milestone runs
1. Claude writes the code or scripts.
2. Kalyan runs them and pastes back output or errors.
3. Fix and repeat until the "done when" check passes.

## Notes
- Dates assume part-time work; estimates, not commitments.
- Riskiest parts: M8 (sanitizing every leak path) and M10 (local model quality on 8 GB while developing).
- Phase 0 is the cheapest and the most important. Skipping it risks building the wrong thing.
- The lab runs free on GitHub Actions instead of a cloud VM.
