"""The guard's three rate states, pinned at the guard and not only at the aggregate.

`scripts/scope_guard_selftest.py` drives every case through `check_lanes.limits_for`, which is the real path a
request takes. That leaves the guard's own fallback untested: a terms dict with no basis at all never reaches it
from the aggregate, because the aggregate has already decided. So these tests hand the guard the dict directly,
which is the only way to prove the fallback is not a green light wired to nothing.

The states are the point. Before 2026-12-17 one field carried two of them - a programme whose policy publishes no
number, and a programme nobody had read - and the guard refused both with the same sentence.
"""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import scope_guard  # noqa: E402

HEADERS = ["User-Agent: BugBountyCI-fixture/1.0"]


def _terms(monkeypatch, **over):
    base = {"host": "x.example", "programs": ["fixture"], "rate_limit_rps": None,
            "required_headers": HEADERS, "rate_limit_basis": None, "rate_limit_quote": None,
            "rate_limit_as_of": None, "automation": "unknown"}
    base.update(over)
    monkeypatch.setattr(scope_guard, "terms", lambda target, authority=None: dict(base))
    return base


def test_a_terms_dict_with_no_basis_is_unread_even_with_the_words_present(monkeypatch):
    """A quote is not a basis. Without the basis field the state is unread, whatever words came with it."""
    _terms(monkeypatch, rate_limit_quote="Do not DDoS our services.", rate_limit_as_of="2026-12-17")
    with pytest.raises(scope_guard.ScopeTermsError) as e:
        scope_guard.require_terms("x.example", "unused.yaml")
    assert "unread" in str(e.value)


def test_manual_only_is_refused_on_automation_not_on_the_missing_rate(monkeypatch):
    _terms(monkeypatch, automation="manual_only",
           rate_limit_quote="Automated tools are not permitted for use in testing.",
           rate_limit_as_of="2026-12-17", rate_limit_basis="none_published")
    with pytest.raises(scope_guard.ScopeTermsError) as e:
        scope_guard.require_terms("x.example", "unused.yaml")
    message = str(e.value)
    assert "manual_only" in message
    assert "rate_limit_rps" not in message, "the refusal must name automation, not pacing"


def test_none_published_with_the_words_is_paced_at_the_estate_default(monkeypatch):
    _terms(monkeypatch, rate_limit_basis="none_published",
           rate_limit_quote="Do not DDoS or otherwise disrupt our services.", rate_limit_as_of="2026-12-17",
           automation="allowed")
    assert scope_guard.pace("x.example", "unused.yaml") == scope_guard.DEFAULT_RPS
    t = scope_guard.require_terms("x.example", "unused.yaml")
    assert "estate default" in t["paced_by"]
    assert scope_guard.headers_for("x.example", None, "unused.yaml")["User-Agent"] == "BugBountyCI-fixture/1.0"


def test_none_published_without_the_words_is_refused(monkeypatch):
    _terms(monkeypatch, rate_limit_basis="none_published", automation="allowed")
    with pytest.raises(scope_guard.ScopeTermsError) as e:
        scope_guard.require_terms("x.example", "unused.yaml")
    assert "quote and date" in str(e.value)


def test_a_published_number_still_wins(monkeypatch):
    _terms(monkeypatch, rate_limit_basis="published", rate_limit_rps=2.0, automation="allowed")
    assert scope_guard.pace("x.example", "unused.yaml") == 2.0


def test_a_recorded_pacing_survives_a_none_published_basis(monkeypatch):
    """ifood: the page publishes no number and the owner recorded 1 rps. The guard keeps 1, it does not
    quietly replace it with the estate default - changing someone's chosen pacing is not this module's job."""
    _terms(monkeypatch, rate_limit_basis="none_published", rate_limit_rps=1.0,
           rate_limit_quote="Do not perform any testing that causes degradation to iFood's services",
           rate_limit_as_of="2026-12-17", automation="allowed")
    assert scope_guard.pace("x.example", "unused.yaml") == 1.0
    assert "owner's recorded pacing" in scope_guard.require_terms("x.example", "unused.yaml")["paced_by"]


def test_the_default_is_not_a_published_limit():
    """0.5 is the estate default, and the only place a programme gets it is a recorded none_published."""
    assert scope_guard.DEFAULT_RPS == 0.5

def test_state_returns_the_reason_as_a_word_not_a_sentence(monkeypatch):
    """A report prints this. If the state were only in the message, the report would have to parse prose - which is
    how the terms report came to carry its own copy of the rule and drift three programmes out of step."""
    _terms(monkeypatch, automation="manual_only", rate_limit_basis="none_published",
           rate_limit_quote="Automated tools are not permitted.", rate_limit_as_of="2026-12-17")
    v = scope_guard.state("x.example", "unused.yaml")
    assert v["allowed"] is False and v["state"] == "manual_only"
    _terms(monkeypatch, rate_limit_basis="unread")
    assert scope_guard.state("x.example", "unused.yaml")["state"] == "unread"
    _terms(monkeypatch, rate_limit_basis="none_published", rate_limit_quote="no number published",
           rate_limit_as_of="2026-12-17", automation="allowed")
    v = scope_guard.state("x.example", "unused.yaml")
    assert v["allowed"] is True and v["state"] == "none_published" and v["rps"] == scope_guard.DEFAULT_RPS

