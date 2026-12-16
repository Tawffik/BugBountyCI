"""The refusal rule, proved on a register this test builds itself.

Why this file exists. `tests/test_authoritative_scope.py` reads the real register, which lives
outside the repository, so on any box without `BB_SCOPE_DATA` it is 16 skips - and a skip is
not a verification. Worse, the register changes: on 2026-12-16 CI failed because one test
named a programme as its example and the register had stopped matching the example, so the
test was right about the rule and stale about the subject.

These four tests need nothing but a temporary file. They always run, they always prove the
four kinds of refusal, and they cannot go stale because the register they describe is written
here. The register-dependent tests stay in the other file, where their skips are visible in
the count.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))

import check_lanes as c  # noqa: E402

FIXTURE = """
programs:
  - id: alpha
    live: true
    in_scope:
      - pattern: "*.alpha.example"
    excluded:
      - pattern: "cdn.alpha.example"
    record_hosts: ["api.alpha.example"]
  - id: beta
    live: true
    in_scope: []
    excluded: []
    record_hosts: ["beta.example", "www.beta.example"]
  - id: gamma
    live: false
    in_scope:
      - pattern: "gamma.example"
    excluded: []
    record_hosts: ["gamma.example"]
"""


@pytest.fixture()
def register(tmp_path):
    path = tmp_path / "authoritative_scope.yaml"
    path.write_text(FIXTURE, encoding="utf-8")
    allow, deny = c.load(str(path))
    return allow, deny, str(path)


def test_a_live_programme_with_no_enabled_pattern_is_a_config_defect(register):
    """The distinction the whole rule exists for: this is our gap, not their refusal."""
    allow, deny, path = register
    x = c.explain("beta.example", allow, deny, path)
    assert x["kind"] == "config-defect", x
    assert "CONFIGURATION DEFECT" in x["reason"]
    assert "not a scope refusal" in x["reason"]
    assert x["would_pass"] == [], "no enabled pattern means nothing can pass through it"


def test_a_host_no_programme_names_is_uncovered(register):
    allow, deny, path = register
    x = c.explain("nowhere.example", allow, deny, path)
    assert x["kind"] == "uncovered", x
    assert x["would_pass"] == []


def test_a_host_covered_by_an_enabled_wildcard_is_allowed(register):
    allow, deny, path = register
    x = c.explain("api.alpha.example", allow, deny, path)
    assert x["kind"] == "allowed", x


def test_the_programmes_own_deny_list_beats_the_allow_list(register):
    allow, deny, path = register
    x = c.explain("cdn.alpha.example", allow, deny, path)
    assert x["kind"] == "excluded", x
    assert x["pattern"] == "cdn.alpha.example"


def test_an_offline_programme_does_not_allow_anything(register):
    allow, deny, path = register
    x = c.explain("gamma.example", allow, deny, path)
    assert x["kind"] != "allowed", x
