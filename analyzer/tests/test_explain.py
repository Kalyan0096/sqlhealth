"""M10: explainer and its contradiction checker (no model needed: a fake stands in)."""
import json
from pathlib import Path

import pytest

from analyzer import analyze_path, explain
from analyzer.report import to_html, to_json, to_text

RUN = Path("results/47311075914/repository.sqlite")
pytestmark = pytest.mark.skipif(not RUN.exists(), reason="lab run not present")


@pytest.fixture(scope="module")
def lab():
    repo, fs = analyze_path(str(RUN))
    num = {f.key: i + 1 for i, f in enumerate(fs)}
    by_key = {f.key: f for f in fs}
    f = next(f for f in fs if f.rule_id == 2)              # parameter sniffing on GetOrdersByCustomer
    return repo, fs, num, by_key, f


class Fake:
    name = "fake"

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, messages):
        self.calls.append(messages)
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return a if isinstance(a, str) else json.dumps(a)


def good(f):
    return {"what_happened": f"{f.object} switched to a plan compiled for an atypical @CustomerID value.",
            "why_it_matters": "Typical calls now run a plan that suits them badly.",
            "what_to_do": "Force the previous plan with sp_query_store_force_plan, then apply the lasting fix."}


def test_good_answer_is_accepted(lab):
    _, _, num, by_key, f = lab
    m = Fake(good(f))
    e = explain.explain(f, num, by_key, m)
    assert e["source"] == "model" and len(e["attempts"]) == 1
    # rule 2 recommends T-SQL (OPTIMIZE FOR / RECOMPILE), so the actions are the rules' own words
    assert e["actions"] == "verbatim" and e["text"]["what_to_do"] == explain.fixed_actions(f)
    assert e["text"]["what_happened"] == good(f)["what_happened"]
    assert "what_to_do" not in m.calls[0][0]["content"]          # the model is not asked for actions


def test_risky_actions_keep_their_conditions(lab):
    _, fs, num, by_key, _ = lab
    risky = [f for f in fs if f.status == "new" and explain.fixed_actions(f)]
    assert risky
    for f in risky:
        e = explain.explain(f, num, by_key, Fake({"what_happened": f.title, "why_it_matters": explain.why(f),
                                                  "what_to_do": "Just drop it."}))
        assert e["text"]["what_to_do"] == explain.fixed_actions(f)   # the model's version is ignored
        for r in f.recommendation:
            assert r.strip() in e["text"]["what_to_do"]


def test_plain_actions_are_still_written_by_the_model(lab):
    _, fs, num, by_key, _ = lab
    f = next(f for f in fs if f.status == "new" and f.recommendation and not explain.fixed_actions(f))
    e = explain.explain(f, num, by_key, Fake({"what_happened": f.title, "why_it_matters": explain.why(f),
                                              "what_to_do": "Look at the related findings first."}))
    assert e["actions"] == "model" and e["text"]["what_to_do"] == "Look at the related findings first."


def test_fragmentation_gets_its_own_why(lab):
    _, fs, num, by_key, _ = lab
    f = next(f for f in fs if f.key.startswith("8:frag:"))
    assert "range scans" in explain.facts(f, num, by_key) and "do not help reads" not in explain.facts(f, num, by_key)


def test_blocking_title_puts_the_wait_on_the_blocked_sessions(lab):
    _, fs, *_ = lab
    for f in (f for f in fs if f.rule_id == 6):
        head, _, waits = f.title.partition("; the blocked sessions waited on ")
        assert waits.startswith("LCK_") and "LCK_" not in head


def test_bad_then_good_uses_the_retry_with_reasons(lab):
    _, _, num, by_key, f = lab
    bad = dict(good(f), why_it_matters="You should restart SQL Server.")
    m = Fake(bad, good(f))
    e = explain.explain(f, num, by_key, m)
    assert e["source"] == "model" and len(e["attempts"]) == 2
    assert "restart" in m.calls[1][-1]["content"]          # the retry tells the model what was wrong


@pytest.mark.parametrize("answer", ["not json at all", {"what_happened": "x"}])
def test_unusable_answers_fall_back_to_the_template(lab, answer):
    _, _, num, by_key, f = lab
    e = explain.explain(f, num, by_key, Fake(answer))
    assert e["source"] == "template" and len(e["attempts"]) == 2
    assert explain.check(e["text"], f, explain.facts(f, num, by_key)) == []


@pytest.mark.parametrize("field,extra,reason", [
    ("what_happened", " It got 12.7 times slower.", "number"),
    ("what_happened", " This started at 03:41.", "time"),
    ("what_happened", " Sales.Invoices is affected too.", "name Sales.Invoices"),
    ("why_it_matters", " The root cause is a deadlock.", "deadlock"),
    ("why_it_matters", " It is caused by fragmentation.", "fragmentation"),
    ("what_to_do", " Run DBCC FREEPROCCACHE.", "DBCC FREEPROCCACHE"),
    ("what_to_do", " Then shrink the database.", "shrink"),
    ("what_happened", " It has been resolved.", "over"),
    ("why_it_matters", " This is a low-severity issue.", "severity"),
])
def test_checker_catches_each_kind_of_contradiction(lab, field, extra, reason):
    _, _, num, by_key, f = lab
    a = good(f)
    a[field] += extra
    reasons = explain.check(a, f, explain.facts(f, num, by_key))
    assert any(reason.lower() in r.lower() for r in reasons), reasons


def test_facts_numbers_and_names_are_allowed(lab):
    _, _, num, by_key, f = lab
    fact = explain.facts(f, num, by_key)
    a = good(f)
    a["what_happened"] = f.title                            # every number and name copied from the facts
    assert explain.check(a, f, fact) == []


def test_every_template_passes_the_checker(lab):
    _, fs, num, by_key, _ = lab
    for f in fs:
        assert explain.check(explain.template(f, num, by_key), f, explain.facts(f, num, by_key)) == []


def test_reports_carry_the_explanation(lab):
    repo, fs, num, by_key, f = lab
    ex = explain.explain_all(fs, Fake(good(f)))
    assert set(ex) == {x.key for x in fs if x.status == "new"}
    assert "In plain English (local model)" in to_text(repo, fs, ex)
    assert "explanation" in json.loads(to_json(repo, fs, ex))["findings"][0]
    assert 'class="plain"' in to_html(repo, fs, ex)


def test_eval_passes_without_a_model():
    lines = []
    ok, stats = explain.evaluate(str(RUN), None, lines.append)
    assert ok and stats["contradictions"] == 0 and stats["caught"] == stats["perturbed"] > 0


def test_verbatim_actions_keep_one_recommendation_per_line(lab):
    _, fs, *_ = lab
    f = next(f for f in fs if f.status == "new" and len(f.recommendation) > 1 and explain.fixed_actions(f)
             and any("--" in r for r in f.recommendation))
    lines = explain.fixed_actions(f).split("\n")
    assert lines == [r.strip() for r in f.recommendation]      # a "-- comment" never runs into the next action
