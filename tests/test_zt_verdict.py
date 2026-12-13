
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
    a = zt.verdict("a.example", inputs=ip, published=str(pub))
    assert a["scope"]["status"] == "ALLOWED" and a["verdict"] != "GO" and any("rules page" in w for w in a["why"])
    assert zt.verdict("b.example", inputs=ip, published=str(pub))["verdict"] == "KILL"
    assert zt.verdict("nosource.example", inputs=ip, published=str(pub))["verdict"] == "UNKNOWN"
    assert zt.verdict("c.example", inputs=ip, published=str(pub))["verdict"] == "UNKNOWN"


def test_published_scope_cannot_allow_what_the_authority_refuses():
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
    assert ("gitlab.com", "gitlab-h1") in c.provenance_allows()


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
