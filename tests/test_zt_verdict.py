
import os as _os
import pytest as _pytest

pytestmark = _pytest.mark.skipif(
    not _os.environ.get("BB_SCOPE_DATA"),
    reason="BB_SCOPE_DATA is not set: these assertions read the scope records, which live outside the repository")
import os, sys, textwrap
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scope"))
import zt

def mk(tmp_path, body):
    p = tmp_path / "in.yaml"; p.write_text(textwrap.dedent(body)); return str(p)

def test_denied_host_is_kill(tmp_path):
    r = zt.verdict("evil.example", inputs=mk(tmp_path, "programs: {}"))
    assert r["verdict"] == "UNKNOWN" and r["scope"]["status"] == "DENIED"   # no recorded program page: unknown, never ALLOWED

def test_allowed_but_columns_missing_is_unknown(tmp_path):
    r = zt.verdict("api.dropbox.com", inputs=mk(tmp_path, "programs: {}"))
    assert r["scope"]["status"] == "ALLOWED" and r["scope"]["rps"] == 5
    assert r["verdict"] == "UNKNOWN" and r["cols"]["payout"] == "UNKNOWN"

def test_go_needs_every_column(tmp_path):
    full = """
    programs:
      dropbox:
        payout: "quoted from page, table dated X"
        standing: "no duplicates found"
        adversarial: {verdict: pursue, link: "https://example.invalid/e"}
        preflight: pass
    """
    assert zt.verdict("api.dropbox.com", inputs=mk(tmp_path, full))["verdict"] == "GO"
    missing = full.replace("preflight: pass", "")
    assert zt.verdict("api.dropbox.com", inputs=mk(tmp_path, missing))["verdict"] == "UNKNOWN"

def test_dead_or_unread_policy_blocks_go(tmp_path):
    dead = """
    programs:
      dropbox: {payout: a, standing: b, adversarial: {verdict: dead, link: x}, preflight: pass}
    """
    assert zt.verdict("api.dropbox.com", inputs=mk(tmp_path, dead))["verdict"] == "KILL"
    r = zt.verdict("superdrug.com", inputs=mk(tmp_path, "programs: {bbci-measurement: {payout: a, standing: b, adversarial: {verdict: pursue}, preflight: pass}}"))
    assert r["verdict"] != "GO"   # legacy label, policy page never read

def test_page_and_missing_scope_fail_closed(tmp_path):
    out = tmp_path / "v.html"
    rc = zt.main(["verdict", "api.dropbox.com", "--html", str(out), "--inputs", mk(tmp_path, "programs: {}")])
    assert rc == 0 and 'dir="rtl"' in out.read_text(encoding="utf-8")
    bad = tmp_path / "bad.yaml"; bad.write_text("version: 1\nprograms: []\n")
    assert zt.main(["verdict", "x.com", "--scope", str(bad)]) == 2


def _old_unverified(tmp_path):
    r = zt.verdict("superdrug.com", inputs=mk(tmp_path, "programs: {}"))
    out = zt.page([r])
    assert "غير مؤكد" in out and "داخل النطاق" not in out
    assert zt.line(r).split("|")[1].strip().startswith("UNVERIFIED")
    ok = zt.page([zt.verdict("api.dropbox.com", inputs=mk(tmp_path, "programs: {}"))])
    assert "داخل النطاق" in ok


def test_published_scope_states(tmp_path):
    pub = tmp_path / "pub.yaml"
    pub.write_text("hosts:\n - {host: a.example, program: p1, in_scope: true, source: 'https://x.invalid', as_of: '2026-12-03', rules_read: false}\n - {host: b.example, program: p1, in_scope: false, source: 'https://x.invalid', as_of: '2026-12-03'}\n - {host: nosource.example, program: p1, in_scope: true}\n")
    ip = mk(tmp_path, "programs: {}")
    # Rewritten 2026-12-15. This test used to assert that a.example - in the published file, absent from the
    # authority - came back ALLOWED with a "rules page" note. That was the allow-path, and it is the defect: the
    # page may not overturn the gate. The three branches that remain are pinned here instead.
    a = zt.verdict("a.example", inputs=ip, published=str(pub))
    assert a["scope"]["status"] == "DENIED" and a["verdict"] == "KILL", a
    assert any("cannot overturn the gate" in w for w in a["why"]), a["why"]
    assert zt.verdict("b.example", inputs=ip, published=str(pub))["verdict"] == "KILL"
    assert zt.verdict("nosource.example", inputs=ip, published=str(pub))["verdict"] == "UNKNOWN"
    assert zt.verdict("c.example", inputs=ip, published=str(pub))["verdict"] == "UNKNOWN"


def test_published_scope_cannot_allow_what_the_authority_refuses(tmp_path):
    """Reversed on 2026-12-11. This test used to assert the opposite.

    It read `assert c.allowed("gitlab.com", ...)` and passed, because `load()` merged every `in_scope: true`
    row of `scope/published_scope.yaml` into its allow list. The generated authority holds gitlab
    `not_approved` with no enabled pattern, and the owner's rule 56 refuses GitLab outright, so the gate was
    allowing a host the owner had refused: two authorities inside one gate, and the weaker one decided. The
    allows from published_scope are gone; its denies stay, because a programme's own "out of scope" row only
    ever restricts.
    """
    import check_lanes as c
    if not os.environ.get("BB_SCOPE_DATA"):
        import pytest
        pytest.skip("BB_SCOPE_DATA is not set: the scope records live outside this repository")
    allow, deny = c.load()
    assert not c.allowed("gitlab.com", allow, deny)
    assert not c.allowed("docs.gitlab.com", allow, deny)       # not listed: default-deny
    assert not c.allowed("example.org", allow, deny)
    # The demonstration used to be gitlab's own row in the committed published file, which no longer exists:
    # scope-data's published_scope.yaml is generated from the authority as of 2026-12-15, so it cannot carry an
    # in_scope row for a programme the authority refuses. The property is the same and is now pinned on a fixture,
    # where a data change cannot take the assertion away with it.
    import shutil
    d = tmp_path / "scope"
    d.mkdir()
    shutil.copy(c.default_path(), d / "authoritative_scope.yaml")
    (d / "published_scope.yaml").write_text(
        "hosts:\n - {host: gitlab.com, program: gitlab-h1, in_scope: true, source: 'https://x.invalid', "
        "as_of: '2026-12-03', rules_read: true}\n", encoding="utf-8")
    allow2, deny2 = c.load(str(d / "authoritative_scope.yaml"))
    assert not c.allowed("gitlab.com", allow2, deny2)
    assert ("gitlab.com", "gitlab-h1") in c.provenance_allows(str(d / "authoritative_scope.yaml"))


def test_published_entry_without_rules_read_not_allowed(tmp_path):
    import check_lanes as c, shutil
    d = tmp_path / "scope"; d.mkdir()
    data = os.environ.get("BB_SCOPE_DATA")
    if not data:
        import pytest
        pytest.skip("BB_SCOPE_DATA is not set: the scope records live outside this repository")
    shutil.copy(c.default_path(), d / "authoritative_scope.yaml")
    (d / "published_scope.yaml").write_text("hosts:\n - {host: r.example, program: p, in_scope: true, source: 'https://x.invalid', as_of: '2026-12-03', rules_read: false}\n")
    allow, deny = c.load(str(d / "authoritative_scope.yaml"))
    assert not c.allowed("r.example", allow, deny)


def test_payment_setup_never_blocks_go():
    g = zt.global_inputs()
    assert g["payment_setup"]["blocks_go"] is False and "54720747" in g["payment_setup"]["source"]
    assert g["hackerone_alias"]["handle"]


def test_a_published_page_cannot_overturn_the_gate(tmp_path):
    """The page a person reads to decide whether a host is safe may not say ALLOWED where the gate refuses.

    2026-12-15: `check_lanes.py --host gitlab.com` -> DENY, exit 1, "no programme in the authority names this host
    or a parent of it", while `zt.py verdict gitlab.com` printed ALLOWED gitlab-h1, because the published scope
    file carried a 2026-12-03 row for a programme the authority holds as approved: false, in_scope: []. The
    allow-path was removed from the gate on 2026-12-11 and left standing in the page.
    """
    scope = tmp_path / "auth.yaml"
    scope.write_text(textwrap.dedent("""
        version: 1
        programs:
          - id: gitlab-h1
            approved: false
            live: false
            in_scope: []
            excluded: []
    """), encoding="utf-8")
    pub = tmp_path / "published_scope.yaml"
    pub.write_text(textwrap.dedent("""
        hosts:
        - host: gitlab.com
          program: gitlab-h1
          in_scope: true
          source: https://hackerone.com/gitlab
          as_of: '2026-12-03'
          rules_read: true
    """), encoding="utf-8")
    r = zt.verdict("gitlab.com", scope=str(scope), inputs=mk(tmp_path, "programs: {}"), published=str(pub))
    assert r["scope"]["status"] == "DENIED", r["scope"]
    assert r["verdict"] == "KILL", r
    why = " ".join(r["why"])
    assert "cannot overturn the gate" in why, why
    assert "https://hackerone.com/gitlab" in why, "the disagreement must name its source: " + why
    line = zt.line(r)
    assert "ALLOWED" not in line and "DENIED-BY-AUTHORITY" in line, line
    assert "ALLOWED" not in zt.page([r])


def test_a_denied_host_with_no_published_row_is_still_unconfirmed(tmp_path):
    """Deleting the allow-path must not change the branch that had nothing to allow."""
    scope = tmp_path / "auth.yaml"
    scope.write_text("version: 1\nprograms: []\n", encoding="utf-8")
    pub = tmp_path / "published_scope.yaml"
    pub.write_text("hosts: []\n", encoding="utf-8")
    r = zt.verdict("evil.example", scope=str(scope), inputs=mk(tmp_path, "programs: {}"), published=str(pub))
    assert r["scope"]["status"] == "DENIED" and r["verdict"] == "UNKNOWN", r
    assert "program scope page not recorded for this host" in " ".join(r["why"])


def test_the_page_and_the_gate_use_one_vocabulary(tmp_path):
    """okx read CONFIGURATION DEFECT at the gate and UNCONFIRMED at the page, for one fact.

    The page re-derived its own words instead of asking check_lanes.explain(), which already distinguishes the
    reasons. A programme approved with no recorded pattern is our defect, not a scope refusal, and both readers
    must say so in the same words.
    """
    scope = tmp_path / "auth.yaml"
    scope.write_text(textwrap.dedent("""
        version: 1
        programs:
          - id: okx
            approved: true
            live: true
            in_scope: []
            excluded: []
            record_hosts: [okx.com, www.okx.com]
    """), encoding="utf-8")
    pub = tmp_path / "published_scope.yaml"
    pub.write_text("hosts: []\n", encoding="utf-8")
    r = zt.verdict("okx.com", scope=str(scope), inputs=mk(tmp_path, "programs: {}"), published=str(pub))
    assert r["scope"]["state"] == "config_defect", r["scope"]
    assert r["verdict"] == "KILL", r
    assert r["why"] and r["why"][0].startswith("CONFIGURATION DEFECT"), r["why"]
    assert "CONFIG-DEFECT" in zt.line(r), zt.line(r)
    assert "عيب عندنا" in zt.page([r])
