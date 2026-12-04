"""M5 rules engine: turns a collector repository into findings with evidence."""
from .data import Repo
from .rules import RULE_NAMES, T, Finding, analyze


def analyze_path(path, until=None, since=None, hours=None):
    repo = Repo(path, until, since, hours)
    return repo, analyze(repo)
