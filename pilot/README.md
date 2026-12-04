# SQL Health Intelligence: pilot guide

A pilot runs the collector against one **non-production** SQL Server for about a week, then
produces a findings report and a trust pack. Nothing leaves the collector machine unless you
send the bundle yourself.

**What it never does:** read a row of your data, change anything on the server, store literal
values from queries, or connect anywhere except your SQL Server. Each of these is checked and
shown in the trust pack at the end.

| Step | Who | Time |
|---|---|---|
| 1. Pre-check | DBA (sysadmin) | 5 min |
| 2. Create the read-only login | DBA (sysadmin) | 5 min |
| 3. Install on the collector machine | DBA or IT | 10 min |
| 4. Settings and check | DBA | 5 min |
| 5. Collect | runs by itself | ~7 days |
| 6. Report and review | DBA | 30-60 min |
| 7. Finish and remove | DBA (sysadmin) | 5 min |

## Requirements

- SQL Server 2016 or later (Query Store), on Windows or Linux. Developer, Standard or Enterprise.
  Tested on Windows with 2016 SP3, 2019 and 2022, and on Linux with 2022. On 2016, Query Store does
  not record tempdb use or waits per query, so the tempdb-spill check is not available there.
- **Query Store ON** in each database you want covered (step 1 shows this).
- **SQL Server and Windows authentication mode** (mixed mode). The collector logs in with its own
  SQL login, so a server that accepts Windows logins only rejects it (error 18456). Changing the mode
  needs a restart of SQL Server, so check it early: `SELECT SERVERPROPERTY('IsIntegratedSecurityOnly')`
  must return 0.
- **TCP/IP enabled** on the instance. Developer and Express editions install with it off. Turn it
  on in SQL Server Configuration Manager (Protocols for <instance>, then TCP/IP), and restart SQL Server.
- A **collector machine** that stays on for the week and can reach the server's SQL port: a jump
  box, a utility server or an always-on workstation. Windows, macOS or Linux.
- Python 3.9 or later on that machine, and about 2 GB of free disk.

## 1. Pre-check (read-only)

Run `pilot/sql/precheck.sql` in SSMS, or:

```
sqlcmd -S <server> -E -C -i pilot/sql/precheck.sql
```

It lists the version and, per database, whether Query Store is on. Pick the databases for the
pilot from the ones marked `ready`. For any other database, the last column gives the
`ALTER DATABASE` statement to turn Query Store on. That is your decision: Query Store adds a
little overhead and needs some disk space in the database.

## 2. Create the read-only login

Choose a strong password for `shi_collector` and run `collector/sql/00_collector_login.sql` **once
per pilot database**, as sysadmin. The script creates the login (or resets its password), grants
only performance-state and metadata visibility, explicitly denies SELECT, INSERT, UPDATE, DELETE
and EXECUTE on every schema, then tests what the login can see and prints the result.

PowerShell:

```
foreach ($db in 'AppDb','ReportingDb') {
  sqlcmd -S <server> -E -C -b -v CollectorPassword="<password>" CollectorDb="$db" -i collector\sql\00_collector_login.sql
}
```

bash:

```
for db in AppDb ReportingDb; do
  sqlcmd -S <server> -E -C -b -v CollectorPassword='<password>' CollectorDb="$db" -i collector/sql/00_collector_login.sql
done
```

In SSMS instead: open the script, turn on **Query > SQLCMD Mode**, add these two lines at the top,
and run it once per database:

```
:setvar CollectorPassword "<password>"
:setvar CollectorDb "AppDb"
```

`-E` uses your Windows login. Use `-U <sysadmin login>` for SQL authentication instead. Every
self-test row should say `OK`. A row saying `OK after widening` means that SQL Server version
needed `VIEW SERVER STATE` or `VIEW DATABASE STATE` for that view. It is still read-only.

## 3. Install on the collector machine

Unzip the kit, open a terminal in its folder, and run:

```
python -m pip install -r collector/requirements.txt
```

On Windows use `py` instead of `python` if `python` isn't found.

Optional extras:
- `python -m pip install reportlab` adds the trust pack PDF.
- Plain-English explanations from a local model need `pip install llama-cpp-python` and the model
  file from `lab/get_model.sh` (2.4 GB). Without them the report uses built-in template wording.

## 4. Settings and check

Create the folder `pilot_data` and copy `pilot/pilot.env.example` into it as `pilot.env`. Then set:
- `SHI_SERVER`: the server name or IP.
- `SHI_PORT`: the TCP port. A named instance has its own port; ask your DBA.
- `SHI_DATABASES`: the pilot databases from step 1, comma-separated.

Do not put the password in the file: the tool asks for it. Then run:

```
python -m pilot check
```

`check` does two things:
- **Egress self-test:** proves the tool cannot connect anywhere except your SQL Server.
- **Permission probe:** proves the login cannot read or change data, and runs each listed query once.

It must end with `CHECK: PASS`. The full probe is saved as `pilot_data/probe.txt`.

## 5. Collect

```
python -m pilot collect
```

The collector takes a snapshot every 60 seconds for 7 days. It stops earlier at 2,000 MB, or
whenever you ask it to. Leave the window open. Locking the screen is fine, but sleep, logging
off or rebooting stops the collector. If it stops, run the same command again: it continues in
the same repository, and the gap does no harm.

Change the duration or size limit with `--days 10` or `--max-mb 5000`. To stop it from another
terminal, run `python -m pilot stop`.

Check progress once a day:

```
python -m pilot status
```

`status` shows the size, the growth per day, whether snapshots are still arriving, and any
failing queries.

## 6. Report and review

```
python -m pilot report            # last 24 hours
python -m pilot report --all      # the whole pilot
python -m pilot report --since "2026-12-10 14:00"   # from an incident onward (UTC)
```

Each report goes into `pilot_data/report_<time>/` and is zipped as
`pilot_data/pilot_bundle_<time>.zip`. It contains:
- **Findings:** `report.html`, `findings.txt` and `findings.json`, with evidence and plain-English explanations.
- **`findings_review.csv`:** one row per finding, for you to fill in (see below).
- **Trust pack:** `trust_pack.html`, plus a PDF if reportlab is installed.
- **Proof files:** the privacy scan, the audit-log check and the egress self-test.

The repository itself is **not** in the bundle. Add it with `--include-repository` only if you
are happy to share it; the trust pack shows what it contains.

**Please fill in `findings_review.csv`.** This is what the pilot measures:
- Is each finding a real problem?
- Did you already know about it?
- How many minutes did it take to confirm with the report, and how long would it usually take?
- What did you change?

`python -m pilot score pilot_data/report_<time>/findings_review.csv` prints the totals.

## 7. Finish and remove

1. `python -m pilot stop`, then wait until the collector window says it stopped.
2. As sysadmin, run `pilot/sql/remove_login.sql`. It drops the `shi_collector` user from every
   database and then the login, and ends by printing `REMOVED`.
3. Delete the `pilot_data` folder when you no longer need the reports.

## If something goes wrong

| Symptom | Likely cause |
|---|---|
| `check`: "rejected the login (error 18456)" | Wrong password, the login was not created (step 2), or the server is in Windows-only authentication mode (see Requirements). The collector stops instead of retrying, so it never fills the security log with failed logins. |
| `check` cannot connect | TCP/IP off on the instance (see Requirements), wrong `SHI_SERVER`/`SHI_PORT`, a firewall, or a named instance with a dynamic port. Test with `sqlcmd -S tcp:<server>,<port> -U shi_collector`. |
| Probe: login is sysadmin / db_owner / db_datareader | The collector refuses to run with more privilege than it needs. Remove those roles from `shi_collector`. |
| Probe: Query Store queries return nothing | Query Store is off in that database (step 1). |
| `status`: "collector not running?" | The machine slept or rebooted. Run `python -m pilot collect` again. |
| `status`: 7-day projection above 2,000 MB | Keep `SHI_META_EVERY_MIN=5`, raise `--max-mb`, or cover fewer databases. |
| `remove_login.sql`: "still has an open session" | The collector is still running. Stop it, then run the script again. |
