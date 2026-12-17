
import os as _os
import pytest as _pytest

pytestmark = _pytest.mark.skipif(
    not _os.environ.get("BB_SCOPE_DATA"),
    reason="BB_SCOPE_DATA is not set: these assertions read the scope records, which live outside the repository")
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import check_lanes as c
import yaml


def test_self_check_clean():
    assert c.self_check() == []


def test_unlisted_host_denied():
    a, d = c.load()
    assert not c.allowed("unlisted.example", a, d)
    assert not c.allowed("evil-ably.com", a, d)
    assert not c.allowed("ably.com.evil.com", a, d)


def test_listed_and_wildcard():
    a, d = c.load()
    assert c.allowed("ably.com", a, d) and c.allowed("api.ably.com", a, d)


def test_exclusion_wins():
    a, d = c.load()
    assert not c.allowed("community.shopify.com", a, d)
    assert not c.allowed("status.coinbase.com", a, d)
    assert not c.allowed("status.slack.com", a, d)


def test_wildcard_lane_entry_cannot_widen():
    a, d = c.load()
    assert c.allowed("*.ably.com", a, d)
    assert not c.allowed("*.gitlab.com", a, d)


def test_offline_fixture_not_live():
    a, d = c.load()
    assert not c.allowed("oneplus.ch", a, d)


def test_six_added_programs():
    a, d = c.load()
    for h in ["www.coinbase.com", "www.paypal.com", "slack.com", "api.slack.com", "github.com",
              "dropbox.com", "api.dropbox.com", "classdojo.com", "x.classdojo.com"]:
        assert c.allowed(h, a, d), h
    # The apex of an enabled wildcard is in scope since the owner's ruling of 2026-12-15: *.coinbase.com covers
    # coinbase.com, so these two moved from the refused list to the allowed one. What stays refused is what no
    # pattern names at all, in either direction.
    for h in ["coinbase.com", "paypal.com"]:
        assert c.allowed(h, a, d), h
    for h in ["www.github.com", "www.dropbox.com", "docsend.com", "example.com"]:
        assert not c.allowed(h, a, d), h


def test_dropbox_limits_readable():
    r = c.limits_for("api.dropbox.com")
    assert r["rate_limit_rps"] == 5 and r["required_headers"]
    assert c.limits_for("www.coinbase.com")["rate_limit_rps"] is None


def test_pending_never_allowed():
    data = yaml.safe_load(open(c.default_path()))
    a, deny = c.load()
    for e in data["pending_decision"]["entries"]:
        assert not c.allowed(e["domain"], a, deny), e["domain"]


def test_lane_file_fails(tmp_path):
    f = tmp_path / "lane.txt"
    f.write_text("ably.com\nnot-listed.example\n")
    assert c.main(["--lane", f"txt:{f}"]) == 1


# --- a refusal must say which refusal it is -------------------------------------------
# "not in authoritative_scope.yaml" is true and useless: a wildcard that does not cover its
# apex, a programme deny list, a programme present but not approved, and a host nobody names
# each need a different next step. These pin the four kinds, and the two mistakes the first
# draft of explain() made, because both were the estate's own failure in miniature.


def _record_hosts():
    d = yaml.safe_load(open(_os.environ["BB_SCOPE_DATA"] + "/authoritative_scope.yaml", encoding="utf-8"))
    return sorted({h.lower() for p in d.get("programs") or [] for h in (p.get("record_hosts") or [])})


def test_apex_allowed_by_the_wildcard_is_not_reported_as_refused():
    """api.ably.com is covered by the enabled *.ably.com, so it is allowed, not apex-only."""
    a, deny = c.load()
    assert c.allowed("api.ably.com", a, deny) is True
    x = c.explain("api.ably.com", a, deny)
    assert x["kind"] == "allowed", x
    assert x["would_pass"] == []


def test_an_unapproved_record_is_never_reported_as_a_configuration_defect():
    """The register itself: any programme the authority carries as not live and whose record names hosts must
    come back as not-approved, never as "approved with 0 pattern(s) enabled". Asked of the register, so it
    cannot go stale on an example."""
    a, deny = c.load()
    checked = 0
    for prog in _programmes():
        if prog.get("live"):
            continue
        for host in (prog.get("record_hosts") or [])[:3]:
            if "*" in host:
                continue  # a wildcard is a pattern, not a host, and explain() is asked about hosts
            x = c.explain(host, a, deny)
            if x.get("programme") != prog.get("id"):
                continue  # another programme's entry answered first, which is a different rule
            assert x["kind"] != "config-defect", (prog.get("id"), host, x)
            if x["kind"] == "not-approved":
                assert "is approved with" not in x["reason"], x
                checked += 1
    if not checked:
        _pytest.skip("the register carries no unapproved record with hosts today, so there is no subject "
                     "for this rule; tests/test_scope_explain_fixture.py proves it without the register")


def test_a_candidate_must_pass_through_this_programme_not_another_programmes_allow():
    """A refusal must not send the next lane to a host it cannot use, and the rule is tested
    over whatever the register holds rather than over a named example.

    This test named bitwarden, then vercel, and on 2026-12-16 vercel stopped being a programme
    whose record names a host with no enabled pattern, so CI failed on a test that was right
    about the rule and stale about the example. The rule is: for every programme in the
    register that is live and has no enabled pattern, a host its record names comes back as
    CONFIGURATION DEFECT, and everything in would_pass is a host the authority actually allows.
    That cannot go stale, because it is asked of the register itself.
    """
    a, deny = c.load()
    checked = 0
    for prog in _programmes():
        if not prog.get("live") or (prog.get("in_scope") or []):
            continue
        for host in (prog.get("record_hosts") or [])[:3]:
            x = c.explain(host, a, deny)
            assert x["kind"] == "config-defect", (prog.get("id"), host, x)
            assert "CONFIGURATION DEFECT" in x["reason"] and "not a scope refusal" in x["reason"], x
            for h in x["would_pass"]:
                assert c.allowed(h, a, deny), (h, x)
            checked += 1
    if not checked:
        _pytest.skip("the register has no live programme with an empty pattern list today, "
                     "so there is no subject for this rule; the fixture module proves it "
                     "without the register (tests/test_scope_explain_fixture.py)")


def _programmes():
    d = yaml.safe_load(open(_os.environ["BB_SCOPE_DATA"] + "/authoritative_scope.yaml", encoding="utf-8"))
    return d.get("programs") or []


def test_a_wildcard_covers_its_own_apex():
    """The owner's ruling, 2026-12-15: *.doctolib.com covers doctolib.com.

    This test pinned the opposite until that night, and the stricter reading cost the estate the one host a lane
    types first. Both directions are pinned here: the apex passes, and an enabled apex still does not cover a
    subdomain, because that would be a widening nobody wrote down.
    """
    a, deny = c.load()
    assert c.matches("coinbase.com", "*.coinbase.com") is True
    assert c.allowed("coinbase.com", a, deny) is True, c.explain("coinbase.com", a, deny)
    x = c.explain("coinbase.com", a, deny)
    assert x["kind"] == "allowed", x
    assert c.matches("api.coinbase.com", "coinbase.com") is False
    assert c.matches("notcoinbase.com", "*.coinbase.com") is False


def test_programme_deny_list_beats_the_allow_list():
    a, deny = c.load()
    x = c.explain("cdn.shopify.com", a, deny)
    assert x["kind"] == "excluded", x
    assert x["pattern"] in deny, x


def test_uncovered_host_says_so():
    a, deny = c.load()
    x = c.explain("not-listed.example", a, deny)
    assert x["kind"] == "uncovered", x
    assert x["would_pass"] == []


def test_explain_agrees_with_allowed_over_every_host_the_authority_names():
    """The refusal text must never contradict the verdict it explains."""
    a, deny = c.load()
    disagree = [h for h in _record_hosts() if (c.explain(h, a, deny)["kind"] == "allowed") != c.allowed(h, a, deny)]
    assert disagree == [], disagree[:10]
