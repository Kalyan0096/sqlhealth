# M1: Demand validation interview kit

**Goal:** 10-15 conversations in 2 weeks. **Gate 1 (end of week 2):** at least 5 say they would run a pilot, and at least 2 can name who owns the budget.

**Rule for every call:** ask about what they did last time, not what they would do. "Would you use…" answers are noise. "Last month we spent 6 hours on…" is a signal.

---

## 1. Hypotheses each call tests

| # | Hypothesis | Strong signal | Kill signal |
|---|---|---|---|
| H1 | Slow-query diagnosis is frequent and painful | Can describe a recent incident with hours spent | "Rarely happens" / "Auto-tuning handles it" |
| H2 | Data-privacy rules block cloud/AI tools for DB diagnostics | Names a tool they were *not allowed* to use | "We already send telemetry to X, no problem" |
| H3 | Proof of no egress would speed up security approval | Security lead says "that's what we'd ask for" | "Security would never allow any new agent" |
| H4 | Mid-market budget exists below Redgate/SolarWinds pricing | Names a price range and a budget owner | "No budget for tools, we use free scripts" |
| H5 | Their estate fits v1 (SQL Server 2016+, Query Store on or can be enabled) | Yes on version + Query Store | Mostly 2012/2014, or Query Store forbidden |

---

## 2. Interview script (25-30 min)

### Opening (2 min)
> "Thanks for the time. I'm building a tool for SQL Server performance diagnosis and I'm not selling anything today. I want to understand how you handle slow queries now. There are no right answers. Your real experience is what helps."

### A. Context (3 min)
1. What's your role, and how many SQL Server instances does your team look after?
2. Which versions and editions? Is Query Store turned on anywhere?
3. Is it prod only, or do you have non-prod copies?

### B. The last incident (8 min) — the most important part (H1)
4. Tell me about the last time a query or a job suddenly got slow. When was it?
5. How did you find out: a user complaint, an alert, or a monitoring tool?
6. Walk me through what you did, step by step. What did you open first?
7. How long until you knew the cause? How long until it was fixed?
8. What was the cause in the end? (plan change, stats, index, blocking, a deploy…)
9. How often does something like that happen? Per week or per month?
10. What was the hardest part: finding it, proving the cause, or getting approval for the fix?

### C. Current tools (5 min) (H2, H4)
11. What do you use today? (SSMS, Query Store reports, sp_BlitzFirst/First Responder Kit, Redgate Monitor, SolarWinds DPA, SentryOne, Idera, scripts…)
12. Have you looked at any tool and *not* been allowed to use it? Why not?
13. Has anyone pasted a query plan or query text into ChatGPT or Copilot to get help? What does company policy say about that?
14. What do you pay for monitoring today, roughly? Who signed off on it?

### D. Security and data rules (5 min) (H2, H3)
15. If a new tool needed to read performance metadata from your servers, what would security ask for before saying yes?
16. How long did the last security approval for a new tool take?
17. *(show the "data boundary" list, collected vs never collected)* Would this list pass your security review? What's missing or worrying?
18. If the tool produced a signed report proving which fields it read and that nothing left the network, would that help? Who would read it?

### E. Pilot and budget (5 min) (H4, Gate 1)
19. If I gave you a free 2-week pilot on a non-production server, would you run it? What would need to be true?
20. What result would make it worth paying for? (time saved, incidents caught…)
21. Who would own the budget for something like this? Can you name the person or role?
22. Who else should I talk to? (Ask for 1-2 introductions.)

### Close (1 min)
> "Can I send you a short summary and come back to you when there's a pilot build?"

---

## 3. Scoring each call (fill in the tracker right after the call)

| Field | Score |
|---|---|
| Pain (H1) | 0 = no recent incident · 1 = incident, under 1 hour · 2 = incident costing hours, monthly or more often |
| Privacy blocker (H2) | 0 = none · 1 = general concern · 2 = named a tool or AI they were blocked from using |
| Trust pack value (H3) | 0 = indifferent · 1 = "nice" · 2 = "that is what security asks for" |
| Fit (H5) | 0 = no · 1 = partly · 2 = 2016+ with Query Store available |
| **Would pilot** | Yes / Maybe / No. Count only a **Yes** with a stated condition you can meet |
| **Budget owner named** | Yes only if they named a person or a specific role |

**Gate 1 pass:** "Would pilot = Yes" is 5 or more AND "Budget owner named = Yes" is 2 or more.
**Change direction if:** pain scores are mostly 0-1 (the problem is too small), or privacy scores are mostly 0 (the privacy angle doesn't set the product apart, so compete on diagnosis depth instead).

---

## 4. Who to talk to (target list of 10-15)

Aim for this mix: **8 DBAs / DB leads, 4 security or IT-risk people, 2-3 IT heads who own budgets**.

| Segment | Why | Where to find them |
|---|---|---|
| NBFCs, small finance banks, co-op banks | Regulated, often SQL Server-heavy, mid-market budgets | Your existing NBFC contacts: ask their IT head for a 20-minute intro to the DBA |
| Hospitals / diagnostic chains | Patient-data rules, older SQL Server estates | LinkedIn: "Database Administrator" + hospital names in Hyderabad/Bengaluru |
| Insurance brokers / TPAs | Policy data, strict on vendor access | LinkedIn, insurance IT meetups |
| IT services firms running DBA-as-a-service | One conversation covers many estates; possible channel partner | LinkedIn: "SQL Server DBA" + "managed services" |
| Independent SQL Server consultants | Talk to dozens of clients; quick to reach | r/SQLServer, SQLServerCentral, Data Platform user groups (e.g. Data Platform Summit / local SQL user groups) |

**LinkedIn search strings**
- `"SQL Server DBA" AND (bank OR NBFC OR insurance OR hospital)` → filter: India, 2nd connections
- `"Database Administrator" AND "Query Store"`
- `"Information Security" AND (NBFC OR "small finance bank")`

**Connection message (under 300 characters)**
> Hi {name}, I'm building a privacy-first SQL Server performance diagnosis tool for regulated companies. Not selling. I'd value 20 minutes on how you handle slow queries today. Would you be open to a quick call this week?

**Follow-up after "yes"**
> Thanks {name}! Here's a slot link / do {two times} work? The questions are about your last slow-query incident and what your security team requires before approving tools. No prep needed.

---

## 5. After 10 calls: write the Gate 1 memo
1. Tracker totals: pilot yes, budget owners named, average pain score.
2. Top 3 quotes on pain and top 3 on security.
3. Most common root causes they mentioned. This checks the 11-rule list.
4. Decision: **Go**, **Change direction** (say how), or **Stop**.
