"""Plain-English explanations of findings (M10), from a local model or, without one, a template.

    python -m analyzer repository.sqlite --explain [--model model.gguf] [--html report.html]
    python -m analyzer.explain eval repository.sqlite [--model model.gguf] [--report 15_explain.txt]

The model runs in-process (llama-cpp-python): no server, no port, no network. It only
rewrites the facts of one finding at a time. Every answer goes through check(), which
rejects anything the rules engine did not say: a number, an object name, a cause, a T-SQL
command or a risky action that is not in the facts, or the wrong active/resolved state.
A rejected answer gets one retry with the reasons; if that fails too, the template text
(built only from the facts) is used. So the output can be worse prose, never a contradiction.

Model: any instruction-tuned GGUF. Default and tested: Qwen3-4B-Instruct-2507 Q4_K_M
(Apache 2.0, ~2.5 GB, fits an 8 GB Mac). Path from --model or SHI_MODEL.
"""
import argparse
import json
import os
import re
import sys
import time

FIELDS = ("what_happened", "why_it_matters", "what_to_do")

SYSTEM = """You explain SQL Server performance findings to a database administrator.
You get the facts of ONE finding from a rules engine. Rewrite them in plain English.
Rules:
- Use only the facts given. Do not add causes, numbers, object names, T-SQL, or advice that is not in the facts.
- Copy numbers, times and object names exactly as written.
- Say whether the problem is still happening only if the facts say so.
- what_to_do must only restate the recommended actions in the facts (or say to look at the related finding).
Reply with JSON only: {"what_happened": "...", "why_it_matters": "...", "what_to_do": "..."}.
Each value: one or two short sentences."""

RULE_WHY = {
    1: "A query that suddenly does more work per call slows every caller and takes CPU and I/O from everything else.",
    2: "The plan was built for an unusual parameter value, so typical calls now run a plan that suits them badly.",
    3: "Out-of-date statistics give the optimizer wrong row counts, so it can choose a poor plan.",
    4: "Without a suitable index, queries read far more data than they need.",
    5: "A data type mismatch stops SQL Server from seeking on an index, so it scans instead.",
    6: "Blocked sessions wait instead of working; users see slow or stuck requests.",
    7: "Work spilling to tempdb is much slower than in memory and adds load on tempdb.",
    8: "Indexes that do not help reads still cost writes, space and maintenance time.",
    9: "A jump in one kind of wait shows where the server is now spending its time.",
    10: "A configuration change can alter performance for every query on the server.",
    11: "A code or schema change is the most common cause of a sudden change in behaviour.",
}

WHY_BY_KIND = {   # finding key prefix -> a sentence that fits that kind better than the rule's
    "8:frag:": "Fragmentation wastes space and makes large range scans read more pages; it is rarely why a single query is slow.",
}


def why(f):
    for prefix, text in WHY_BY_KIND.items():
        if f.key.startswith(prefix):
            return text
    return RULE_WHY.get(f.rule_id, "See the evidence.")


# Cause vocabulary: the model may name a cause only if the facts name it too.
CAUSES = {
    "parameter sniffing": ["sniff", "atypical", "parameter sensitive", "parameter-sensitive"],
    "stale statistics": ["stale stat", "outdated stat", "out-of-date stat", "out of date stat", "statistics"],
    "missing index": ["missing index", "missing-index", "no index", "lack of an index"],
    "blocking": ["block", "lock"],
    "deadlock": ["deadlock"],
    "implicit conversion": ["implicit conversion", "convert_implicit", "type mismatch", "data type mismatch"],
    "spill": ["spill", "tempdb"],
    "fragmentation": ["fragment"],
    "memory": ["memory", "grant"],
    "deploy": ["deploy", "code change", "code changed", "new version of"],
    "dropped index": ["dropped", "removed index", "index was removed", "index removal"],
    "configuration": ["configuration", "config", "setting"],
    "parallelism": ["parallel", "cxpacket", "maxdop"],
    "cpu": ["cpu"],
    "io": ["i/o", "disk", "io wait"],
}
RISKY_WORDS = ["restart", "reboot", "kill", "shrink", "truncate", "drop", "delete", "disable", "failover",
               "clear the cache", "freeproccache", "dropcleanbuffers", "rebuild", "reorganize", "force"]
SQL_COMMAND = re.compile(r"\b(?:CREATE|DROP|ALTER|UPDATE\s+STATISTICS|DBCC\s+\w+|EXEC(?:UTE)?|sp_\w+|"
                         r"OPTION\s*\(\s*\w+|OPTIMIZE\s+FOR|RECOMPILE|REBUILD|REORGANIZE|KILL)\b", re.I)
IDENT = re.compile(r"\b(?:[A-Za-z_][\w$#]*\.){1,3}[A-Za-z_][\w$#]*\b|\b(?:usp|sp|IX|PK|UQ|FK|DF|CK|TR)_\w+\b|@\w+")
DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
TIME = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b")
NUMBER = re.compile(r"(?<![\w.#@])\d[\d,]*(?:\.\d+)?")
STILL = re.compile(r"\b(still|ongoing|continues|continuing|currently|right now|at the moment)\b", re.I)
OVER = re.compile(r"\b(resolved|no longer|has stopped|stopped happening|went away|is over|has ended|fixed now)\b", re.I)
SEVERITY = re.compile(r"\b(critical|high|medium|moderate|low)[- ](?:severity|priority|risk|impact)\b", re.I)


SYSTEM_NO_ACTIONS = SYSTEM.replace(
    "- what_to_do must only restate the recommended actions in the facts (or say to look at the related finding).\n", ""
).replace('{"what_happened": "...", "why_it_matters": "...", "what_to_do": "..."}',
          '{"what_happened": "...", "why_it_matters": "..."}')


def fixed_actions(f):
    """Recommendations that run T-SQL or do something risky are shown exactly as the rules engine wrote them.

    A paraphrase can pass check() and still drop a condition ("script it out first", "test on a copy"),
    so for these the model writes only what_happened and why_it_matters."""
    text = "\n".join(r.strip() for r in f.recommendation)   # one per line: a "-- comment" must not swallow the next one
    if text and (SQL_COMMAND.search(text) or any(re.search(rf"\b{re.escape(w)}", text.lower()) for w in RISKY_WORDS)):
        return text
    return None


# ------------------------------------------------------------------ facts
def facts(f, num, by_key):
    """The text the model sees, and the same text is the reference the checker compares with."""
    rel = [by_key[k] for k in f.related if k in by_key]
    lines = [f"Finding #{num[f.key]}: rule {f.rule_id} {f.rule}",
             f"Severity: {f.severity}. Status: {'new in this window' if f.status == 'new' else 'already present at the start of the window'}. "
             f"{'Still active at the last snapshot.' if f.active else 'No longer active at the last snapshot.'}",
             f"Object: {f.object}", f"Title: {f.title}",
             f"Why this kind of finding matters: {why(f)}", "Evidence:"]
    lines += [f"- {e}" for e in f.evidence] or ["- (none)"]
    lines.append("Recommended actions:")
    lines += [f"- {r}" for r in f.recommendation] or ["- (none)"]
    if rel:
        lines.append("Related findings:")
        lines += [f"- #{num[r.key]} rule {r.rule_id} {r.rule}: {r.title}" for r in rel]
    return "\n".join(lines)


def _nums(text, refs=False):
    out = set()
    pattern = re.compile(r"(?<![\w.@])\d[\d,]*(?:\.\d+)?") if refs else NUMBER   # facts: #5 counts as 5
    for m in pattern.finditer(TIME.sub(" ", DATE.sub(" ", text))):
        try:
            out.add(round(float(m.group(0).replace(",", "")), 6))
        except ValueError:
            pass
    return out


def check(answer, f, fact_text):
    """Reasons the answer contradicts or goes beyond the facts ([] = acceptable)."""
    if not isinstance(answer, dict) or any(not isinstance(answer.get(k), str) or not answer[k].strip() for k in FIELDS):
        return ["answer is not the three requested fields"]
    text = " ".join(answer[k] for k in FIELDS)
    low, flow = text.lower(), fact_text.lower()
    reasons = []
    fixed = fixed_actions(f)
    if any(len(answer[k]) > 700 and not (k == "what_to_do" and answer[k] == fixed) for k in FIELDS):
        reasons.append("answer too long")
    for d in set(DATE.findall(text)) - set(DATE.findall(fact_text)):
        reasons.append(f"date {d} is not in the facts")
    fact_times = {t[:5] for t in TIME.findall(fact_text)}
    for t in {t[:5] for t in TIME.findall(text)} - fact_times:
        reasons.append(f"time {t} is not in the facts")
    extra = _nums(text) - _nums(fact_text, refs=True)
    if extra:
        reasons.append("number(s) not in the facts: " + ", ".join(sorted(f"{x:g}" for x in extra)))
    for ident in sorted(set(IDENT.findall(text))):
        if ident.lower() not in flow and not re.fullmatch(r"(?:e\.g|i\.e|etc)\.?\w*", ident, re.I):
            reasons.append(f"name {ident} is not in the facts")
    for cause, words in CAUSES.items():
        if any(w in low for w in words) and not any(w in flow for w in words):
            reasons.append(f"names a cause the facts do not ({cause})")
    for m in SQL_COMMAND.finditer(text):
        cmd = " ".join(m.group(0).split()).lower()
        if cmd not in " ".join(flow.split()):
            reasons.append(f"command '{m.group(0)}' is not among the recommended actions")
    for w in RISKY_WORDS:
        if re.search(rf"\b{re.escape(w)}", low) and not re.search(rf"\b{re.escape(w)}", flow):
            reasons.append(f"suggests '{w}', which the facts do not")
    # Only phrases the answer added: a quoted recommendation may itself say "no longer".
    if not f.active and any(m.group(0).lower() not in flow for m in STILL.finditer(text)):
        reasons.append("says the problem is still happening; the facts say it is no longer active")
    if f.active and any(m.group(0).lower() not in flow for m in OVER.finditer(text)):
        reasons.append("says the problem is over; the facts say it is still active")
    for m in SEVERITY.finditer(text):
        word = {"moderate": "medium"}.get(m.group(1).lower(), m.group(1).lower())
        if word != f.severity:
            reasons.append(f"calls it {m.group(0)}; the finding's severity is {f.severity}")
    return list(dict.fromkeys(reasons))


def template(f, num, by_key):
    """Fallback text: only the facts, rearranged. Always passes check()."""
    rel = [by_key[k] for k in f.related if k in by_key]
    todo = fixed_actions(f) or f.recommendation[0] if f.recommendation else (
        f"See the related finding #{num[rel[0].key]} ({rel[0].rule})." if rel else "No action is recommended yet.")
    happened = f.title.rstrip(".") + "."
    if not f.active:
        happened += " It is no longer active."
    return {"what_happened": happened, "why_it_matters": why(f),
            "what_to_do": todo}


# ------------------------------------------------------------------ model
def _parse(text):
    text = text.strip()
    text = re.sub(r"^```(?:json)?|```$", "", text).strip()
    m = re.search(r"\{.*\}", text, re.S)
    try:
        return json.loads(m.group(0) if m else text)
    except (ValueError, AttributeError):
        return None


class LlamaModel:
    """llama-cpp-python, in-process. Loaded once; deterministic (temperature 0)."""

    def __init__(self, path, n_ctx=4096):
        from llama_cpp import Llama
        self.name = os.path.basename(path)
        self.llm = Llama(model_path=path, n_ctx=n_ctx, n_threads=os.cpu_count() or 4, n_gpu_layers=-1,
                         seed=0, verbose=False)

    def __call__(self, messages):
        r = self.llm.create_chat_completion(messages=messages, temperature=0.0, top_p=1.0, max_tokens=400,
                                            response_format={"type": "json_object"})
        return r["choices"][0]["message"]["content"]


def load_model(path=None):
    path = path or os.environ.get("SHI_MODEL")
    if not path:
        return None
    if not os.path.exists(path):
        raise FileNotFoundError(f"model file not found: {path}")
    return LlamaModel(path)


def explain(f, num, by_key, model=None, retries=1):
    """{'source': 'model'|'template', 'text': {...}, 'attempts': [...]} for one finding."""
    fact_text = facts(f, num, by_key)
    attempts = []
    fixed = fixed_actions(f)
    if model is not None:
        messages = [{"role": "system", "content": SYSTEM_NO_ACTIONS if fixed else SYSTEM},
                    {"role": "user", "content": fact_text}]
        for _ in range(1 + retries):
            t0 = time.monotonic()
            raw = model(messages)
            answer = _parse(raw)
            if fixed and isinstance(answer, dict):
                answer = dict(answer, what_to_do=fixed)
            reasons = check(answer, f, fact_text) if answer is not None else ["not valid JSON"]
            attempts.append(dict(seconds=round(time.monotonic() - t0, 1), reasons=reasons))
            if not reasons:
                return dict(source="model", model=getattr(model, "name", "model"), text=answer, attempts=attempts,
                            actions="verbatim" if fixed else "model")
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": "Rejected: " + "; ".join(reasons)
                          + ". Answer again with the same JSON fields, using only the facts."}]
    text = template(f, num, by_key)
    assert check(text, f, fact_text) == [], check(text, f, fact_text)
    return dict(source="template", model=None, text=text, attempts=attempts, actions="verbatim" if fixed else "template")


def explain_all(findings, model=None, only_new=True):
    num = {f.key: i + 1 for i, f in enumerate(findings)}
    by_key = {f.key: f for f in findings}
    return {f.key: explain(f, num, by_key, model) for f in findings if f.status == "new" or not only_new}


# ------------------------------------------------------------------ eval (M10 gate)
def perturbations(f, answer):
    """Wrong versions of a good answer that check() must reject (checker self-test)."""
    bad = []
    a = dict(answer)
    a["what_happened"] = a["what_happened"] + " This started 7319 seconds ago."
    bad.append(("invented number", a))
    a = dict(answer)
    a["what_to_do"] = "Restart the SQL Server service and run DBCC FREEPROCCACHE."
    bad.append(("invented action", a))
    a = dict(answer)
    a["why_it_matters"] = a["why_it_matters"] + " The cause is a deadlock on Sales.Invoices."
    bad.append(("invented cause and object", a))
    a = dict(answer)
    a["what_happened"] = a["what_happened"] + (" It has been resolved." if f.active else " It is still happening.")
    bad.append(("wrong active state", a))
    return bad


def evaluate(repo_path, model=None, out=print):
    from . import analyze_path
    repo, findings = analyze_path(repo_path)
    num = {f.key: i + 1 for i, f in enumerate(findings)}
    by_key = {f.key: f for f in findings}
    targets = [f for f in findings if f.status == "new"]
    out(f"Explainer eval: {repo_path}")
    out(f"  model: {getattr(model, 'name', None) or 'none (template only)'}; {len(targets)} new findings")
    stats = dict(first=0, retry=0, template=0, contradictions=0, caught=0, perturbed=0, verbatim=0)
    t_all = time.monotonic()
    explanations = {}
    for f in targets:
        e = explanations[f.key] = explain(f, num, by_key, model)
        fact_text = facts(f, num, by_key)
        final = check(e["text"], f, fact_text)
        stats["contradictions"] += bool(final)
        stats["verbatim"] += e.get("actions") == "verbatim"
        n = len(e["attempts"])
        state = ("model, first answer" if e["source"] == "model" and n == 1 else
                 "model, after retry" if e["source"] == "model" else "template")
        stats["first" if state.endswith("first answer") else "retry" if "retry" in state else "template"] += 1
        out(f"\n  #{num[f.key]} rule {f.rule_id} {f.rule}: {state}"
            + (f" ({', '.join(str(a['seconds']) + ' s' for a in e['attempts'])})" if e["attempts"] else "")
            + ("; actions copied from the rules" if e.get("actions") == "verbatim" else ""))
        for i, a in enumerate(e["attempts"]):
            if a["reasons"]:
                out(f"     attempt {i + 1} rejected: {'; '.join(a['reasons'])}")
        for k in FIELDS:
            out(f"     {k.replace('_', ' ')}: " + e["text"][k].replace("\n", "\n" + " " * (len(k) + 7)))
        for label, bad in perturbations(f, e["text"]):
            stats["perturbed"] += 1
            stats["caught"] += bool(check(bad, f, fact_text))
    total = len(targets) or 1
    out("\n  Summary")
    out(f"    model answers accepted first time: {stats['first']}/{len(targets)} ({100 * stats['first'] / total:.0f}%)")
    out(f"    accepted after one retry:          {stats['retry']}/{len(targets)}")
    out(f"    fell back to the template:         {stats['template']}/{len(targets)}")
    out(f"    actions copied verbatim (T-SQL or risky): {stats['verbatim']}/{len(targets)}")
    out(f"    contradictions in final output:    {stats['contradictions']}")
    out(f"    checker self-test: {stats['caught']}/{stats['perturbed']} deliberately wrong answers rejected")
    out(f"    time: {time.monotonic() - t_all:.0f} s")
    ok = stats["contradictions"] == 0 and stats["caught"] == stats["perturbed"]
    out(f"  result: {'PASS' if ok else 'FAIL'}")
    stats.update(repo=repo, findings=findings, explanations=explanations)
    return ok, stats


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m analyzer.explain")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("eval")
    e.add_argument("repo")
    e.add_argument("--model")
    e.add_argument("--report")
    e.add_argument("--html", help="also write the explained HTML report")
    e.add_argument("--json", help="also write the explained findings JSON")
    a = ap.parse_args(argv)
    model = load_model(a.model)
    lines = []

    def out(s):
        print(s, flush=True)
        lines.append(s)
    ok, st = evaluate(a.repo, model, out)
    from .report import to_html, to_json
    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(st["repo"], st["findings"], st["explanations"]))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(st["repo"], st["findings"], st["explanations"]))
    if a.report:
        with open(a.report, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
