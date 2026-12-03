import os, sys, textwrap
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scope"))
import zt

def mk(tmp_path, body):
    p = tmp_path / "in.yaml"; p.write_text(textwrap.dedent(body)); return str(p)

def test_denied_host_is_kill(tmp_path):
    r = zt.verdict("evil.example", inputs=mk(tmp_path, "programs: {}"))
    assert r["verdict"] == "KILL" and r["scope"]["status"] == "DENIED"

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
