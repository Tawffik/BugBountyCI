"""published_scope.yaml must be a function of the authority, and must refuse rather than go quiet.

Why this file exists. On 2026-12-15 a Doctolib run was admitted by authoritative_scope.yaml - the wildcards
and the named hosts - and then refused all 50 of its discovered hosts with "not named in the programme's
published scope", because the published file carried no Doctolib row at all. The run died at the recon
stage and 76 steps never ran. Two scope documents that can disagree will disagree, so the published file is
now generated from the authority.

What these tests pin:

  * the generator emits one row per enabled pattern and per deny entry, in the schema recon_stage reads;
  * recon_stage's own parser then allows a host under an admitted wildcard and still refuses a deny entry
    that sits INSIDE that wildcard - the two errors are opposite and both are fatal on a live target;
  * a programme with no in_scope row is refused by name instead of producing a file that reads as
    "nothing is in scope";
  * a copy in a different schema is refused by --check, which is the check that would have caught the
    49 `- asset:` rows the secret carried against the 6 `- host:` rows in the repository.
"""
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
GEN = REPO / "scripts" / "published_scope_from_authority.py"

AUTHORITY = {
    "version": 2,
    "generated": {"built_on": "2026-12-15", "records_ref": "fixture"},
    "programs": [
        {
            "id": "demo",
            "approved": True,
            "live": True,
            "status": "approved",
            "evidence": "policy_page_read",
            "approval": {"by": "owner", "on": "2026-12-15", "evidence": "policy_page_read"},
            "source": "https://example.test/programme",
            "rate_limit_rps": 0.5,
            "in_scope": [
                {"pattern": "*.demo.example", "note": "wildcard named in the table"},
                {"pattern": "www.demo.example", "note": "named host"},
            ],
            "excluded": [
                {"pattern": "*.blocked.demo.example", "note": "deny inside the wildcard"},
                {"pattern": "internal.demo.example", "note": "deny inside the wildcard"},
            ],
        },
        {
            "id": "empty",
            "approved": True,
            "live": True,
            "status": "approved",
            "source": "https://example.test/empty",
            "in_scope": [],
            "excluded": [],
        },
        {
            "id": "offline",
            "approved": False,
            "live": False,
            "status": "not_approved",
            "in_scope": [{"pattern": "*.offline.example"}],
            "excluded": [],
        },
    ],
}


def _run(*args, cwd=None):
    return subprocess.run([sys.executable, str(GEN), *args], capture_output=True, text=True, cwd=cwd)


def _authority(tmp_path):
    p = tmp_path / "authoritative_scope.yaml"
    p.write_text(yaml.safe_dump(AUTHORITY, sort_keys=False), encoding="utf-8")
    return p


def test_generates_the_schema_recon_stage_reads(tmp_path):
    auth = _authority(tmp_path)
    out = tmp_path / "published_scope.yaml"
    r = _run("--authority", str(auth), "--out", str(out))
    assert r.returncode == 0, r.stderr
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert list(doc) == ["hosts"], doc.keys()
    rows = {(row["host"], row["program"]): row for row in doc["hosts"]}
    assert ("*.demo.example", "demo") in rows and ("www.demo.example", "demo") in rows
    assert ("*.blocked.demo.example", "demo") in rows
    allow = rows[("*.demo.example", "demo")]
    assert allow["in_scope"] is True and allow["rules_read"] is True
    assert allow["source"] == "https://example.test/programme" and allow["as_of"] == "2026-12-15"
    deny = rows[("*.blocked.demo.example", "demo")]
    assert deny["in_scope"] is False
    # a programme the authority does not carry as live contributes nothing
    assert not [k for k in rows if k[1] == "offline"]


def test_recon_stage_allows_the_wildcard_and_still_refuses_the_deny_inside_it(tmp_path):
    auth = _authority(tmp_path)
    out = tmp_path / "published_scope.yaml"
    assert _run("--authority", str(auth), "--out", str(out)).returncode == 0
    sys.path.insert(0, str(REPO / "scripts"))
    import recon_stage  # noqa: E402

    rows = yaml.safe_load(out.read_text(encoding="utf-8"))["hosts"]
    allowed, _, _, kind = recon_stage.scope_verdict("staging.demo.example", rows)
    assert allowed is True and kind == "in-scope"
    refused, reason, _, kind = recon_stage.scope_verdict("x.blocked.demo.example", rows)
    assert refused is False and kind == "excluded", reason
    refused, reason, _, kind = recon_stage.scope_verdict("internal.demo.example", rows)
    assert refused is False and kind == "excluded", reason
    refused, reason, _, kind = recon_stage.scope_verdict("someone-else.example", rows)
    assert refused is False and kind == "unnamed", reason


def test_a_programme_with_no_row_is_refused_by_name(tmp_path):
    auth = _authority(tmp_path)
    out = tmp_path / "published_scope.yaml"
    assert _run("--authority", str(auth), "--out", str(out)).returncode == 0
    ok = _run("--authority", str(auth), "--require-programme", "demo", "--quiet")
    assert ok.returncode == 0, ok.stderr
    bad = _run("--authority", str(auth), "--require-programme", "nowhere", "--quiet")
    assert bad.returncode == 1
    assert "nowhere" in bad.stderr and "no in_scope row" in bad.stderr


def test_an_authority_with_no_rows_is_refused_rather_than_written(tmp_path):
    p = tmp_path / "authoritative_scope.yaml"
    p.write_text(yaml.safe_dump({"programs": []}, sort_keys=False), encoding="utf-8")
    out = tmp_path / "published_scope.yaml"
    r = _run("--authority", str(p), "--out", str(out))
    assert r.returncode == 1
    assert "no row at all" in r.stderr
    assert not out.exists()


def test_a_copy_in_another_schema_is_refused(tmp_path):
    auth = _authority(tmp_path)
    good = tmp_path / "good.yaml"
    assert _run("--authority", str(auth), "--out", str(good)).returncode == 0
    assert _run("--authority", str(auth), "--check", str(good), "--quiet").returncode == 0
    # the shape the secret carried on 2026-12-15: `- asset:` rows, no host, no program
    other = tmp_path / "other.yaml"
    other.write_text("hosts:\n  - asset: something.example\n    tier: in_scope\n", encoding="utf-8")
    r = _run("--authority", str(auth), "--check", str(other))
    assert r.returncode == 1
    assert "does not match the authority" in r.stderr
