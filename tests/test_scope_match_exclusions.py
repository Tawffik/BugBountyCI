"""The exclusion list has to be read, or a wildcard authorises what the programme refused.

Written 2026-12-17, after a sweep of all 56 programmes found doctolib: the authority enabled `*.doctolib.fr`,
`*.doctolib.com` and `*.siilo.com`, and the programme's own page excludes named subdomains inside those wildcards -
`dmp.doctolib.fr`, `fm.doctolib.fr`, `developers.doctolib.com` and eleven more. `scope_match.in_scope()` read only
`in_scope_hosts` and `assets[].covers`, so every one of those exclusions was inert and the matcher answered
"covered by the published wildcard".

Each case below is one of the four shapes that matters: a wildcard still allows what it should, a named exclusion
refuses inside a wildcard, a wildcard exclusion refuses a subdomain, and an apex named in scope is not collateral.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

from scope_match import in_scope  # noqa: E402


def _doc(in_scope_hosts, out_of_scope_hosts=()):
    return {"in_scope_hosts": list(in_scope_hosts),
            "out_of_scope_hosts": [{"host": h, "reason": "named out of scope"} for h in out_of_scope_hosts]}


def test_a_wildcard_still_authorises_a_subdomain_it_does_not_exclude():
    ok, why = in_scope(_doc(["*.example.com"], ["admin.example.com"]), "www.example.com")
    assert ok, why


def test_a_named_exclusion_inside_a_wildcard_is_refused():
    ok, why = in_scope(_doc(["*.example.com"], ["admin.example.com"]), "admin.example.com")
    assert not ok
    assert "out of scope" in why


def test_a_wildcard_exclusion_refuses_a_subdomain_of_it():
    ok, why = in_scope(_doc(["*.example.com"], ["*.internal.example.com"]), "db.internal.example.com")
    assert not ok


def test_a_wildcard_exclusion_does_not_refuse_the_sibling_it_does_not_cover():
    ok, why = in_scope(_doc(["*.example.com"], ["*.internal.example.com"]), "db.example.com")
    assert ok, why


def test_an_apex_named_in_scope_is_not_collateral_of_its_own_subdomain_exclusion():
    ok, why = in_scope(_doc(["example.com"], ["admin.example.com"]), "example.com")
    assert ok, why


def test_the_exclusion_is_read_before_the_allow_list_even_when_both_match():
    # The order is the point: an allow-list that wins over a deny-list is not an authorisation boundary.
    ok, _ = in_scope(_doc(["*.example.com", "admin.example.com"], ["admin.example.com"]), "admin.example.com")
    assert not ok
