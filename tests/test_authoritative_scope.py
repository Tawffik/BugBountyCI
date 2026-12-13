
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
    # apex not named by these programs, and hosts the pages do not name
    for h in ["coinbase.com", "paypal.com", "www.github.com", "www.dropbox.com", "docsend.com"]:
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
