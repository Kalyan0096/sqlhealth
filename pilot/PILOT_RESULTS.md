# Pilot record (M11)

Copy this file once per pilot (`pilot/results/<customer>.md`, kept private) and fill it in as the
pilot runs. Gate 3 (M12) asks: are 2 pilots completed, and does at least 1 customer agree to pay?

## Customer and estate
- Customer / segment:
- Contact (role), sysadmin DBA (role), budget owner (role):
- SQL Server version and edition; Windows or Linux:
- Databases in the pilot; Query Store already on, or turned on for the pilot:
- Rough size: databases, indexes per database (from `pilot status` rows per collection):

## Setup
- Date started; total setup time (steps 1-4):
- Anything that blocked or slowed setup (security review, firewall, Python install, login creation):
- `pilot check`: PASS / FAIL (what failed):

## Collection
- Days collected; gaps (machine slept, restarts):
- Repository MB/day; SHI_META_EVERY_MIN used:
- Failed queries, if any:

## Findings (from `python -m pilot score findings_review.csv`)
- Findings reviewed / total:
- Real problems / false positives / unsure; precision:
- Real problems the team did not already know about:
- Real problems acted on, and what was changed:
- Minutes to confirm with the tool vs usual minutes without it (medians):
- Each false positive, and why the rule fired:

## Trust
- Trust pack verdicts (5 PASS?):
- Did security or IT review it? Their questions and objections:

## Commercial (Gate 3)
- Would they pay? For what (per server, per estate, a one-off health check)?
- Price they named, or reaction to a price:
- Who signs, and what does the purchase need (vendor onboarding, security questionnaire)?
- Best quote:

## Product follow-ups
- Missing rules or wrong thresholds seen on real data:
- Report or explanation wording that confused the DBA:
