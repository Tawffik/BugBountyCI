"""A programme id is a legitimate lookup for the programme's own terms.

2026-12-17: the scheduled hunt dispatched `target=ifood` - the programme the marker names - and the hunter's
user-agent step answered `ifood: not in the authority`, because `scope_guard.terms()` resolves a host and `ifood` is
not one. The run then refused before any request. The user agent is the programme's term, so an id that names an entry
with `required_headers` must resolve; a near-miss must not.
"""
from __future__ import annotations

import os
import sys
import textwrap

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import scope_guard  # noqa: E402

UA = "Mozilla/5.0 (the programme's own string)"


@pytest.fixture()
def authority(tmp_path):
    p = tmp_path / "authoritative_scope.yaml"
    p.write_text(textwrap.dedent("""
        programs:
          - id: ifood
            records: [ifood]
            approved: true
            live: true
            rate_limit_rps: 1
            required_headers: ["User-Agent: %s"]
            in_scope:
              - pattern: www.ifood.com.br
          - id: other
            approved: true
            live: true
            rate_limit_rps: 2
            required_headers: ["User-Agent: other-agent"]
            in_scope:
              - pattern: other.example
    """ % UA).lstrip(), encoding="utf-8")
    return str(p)


def test_a_programme_id_resolves_the_programmes_user_agent(authority):
    assert scope_guard.require_terms("ifood", authority)["required_headers"] == ["User-Agent: " + UA]


def test_a_host_still_resolves_through_the_host_path(authority):
    assert scope_guard.require_terms("www.ifood.com.br", authority)["required_headers"] == ["User-Agent: " + UA]


def test_an_id_that_is_not_a_programme_still_refuses(authority):
    with pytest.raises(scope_guard.ScopeTermsError):
        scope_guard.require_terms("ifooo", authority)


def test_an_id_does_not_borrow_another_programmes_headers(authority):
    # exact id only: a prefix of a real id must not resolve to that programme's user agent
    with pytest.raises(scope_guard.ScopeTermsError):
        scope_guard.require_terms("ifo", authority)
