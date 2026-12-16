"""A permutation must not prepend a label to a target that already carries one.

2026-12-16: a run on www.marionnaud.fr seeded api.www.marionnaud.fr, app.www.marionnaud.fr and
www.www.marionnaud.fr - names that cannot resolve - and six of its 824 URLs were those hosts, while the real surface
(api.marionnaud.fr, media.marionnaud.fr, the country sites) was never enumerated.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import seed_hosts as sh  # noqa: E402


def test_a_bare_registrable_domain_gets_the_seed_labels():
    hosts, refusals = sh.seeds("marionnaud.fr")
    assert hosts[0] == "marionnaud.fr"
    for name in ("www.marionnaud.fr", "api.marionnaud.fr", "app.marionnaud.fr"):
        assert name in hosts, hosts
    assert refusals == []


def test_a_target_that_already_carries_a_label_is_never_prepended():
    hosts, refusals = sh.seeds("www.marionnaud.fr")
    assert hosts == ["www.marionnaud.fr"], hosts
    assert all(not h.startswith(("api.www.", "app.www.", "www.www.")) for h in hosts)
    refused = {r["name"] for r in refusals}
    assert "api.www.marionnaud.fr" in refused
    assert all(r["decision"] == "rejected" and r["reason"] for r in refusals)


def test_a_two_level_suffix_keeps_its_registrable_domain():
    assert sh.registrable("api.example.co.uk") == "example.co.uk"
    assert sh.registrable("example.co.uk") == "example.co.uk"
    assert sh.registrable("a.b.example.co.uk") == "example.co.uk"


def test_the_registrable_domain_is_seeded_only_when_it_is_in_scope():
    hosts, refusals = sh.seeds("www.marionnaud.fr", in_scope={"www.marionnaud.fr"})
    assert "marionnaud.fr" not in hosts
    assert any(r["name"] == "marionnaud.fr" for r in refusals)

    hosts, _ = sh.seeds("www.marionnaud.fr", in_scope={"www.marionnaud.fr", "marionnaud.fr"})
    assert hosts == ["www.marionnaud.fr", "marionnaud.fr"], hosts
