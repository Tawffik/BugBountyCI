"""D-36: a record host the approval neither enables nor excludes is refused unless a dated baseline carries it.

The state itself is old: a record names more than the owner chose to enable, and for a few programmes that is normal.
What this refuses is a NEW one appearing with no decision behind it, an entry with no reason, and an entry that has
stopped being true - the shape the dataflow baseline established, because a check that is red from the day it is
written is indistinguishable from no check.

Every case here runs the script, not a helper: the refusal is the thing being tested, and a test that calls the
check function directly would pass while the script never called it.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "scope_build.py"


def tree(tmp_path, enabled=("a.example.com",), record_hosts=("a.example.com", "b.example.com")):
    data = tmp_path / "scope-data"
    data.mkdir()
    (data / "approvals.yaml").write_text(
        "programs:\n"
        "- id: demo\n"
        "  approved: true\n"
        "  live: true\n"
        "  status: approved\n"
        "  source: https://example.test/policy\n"
        "  required_headers: []\n"
        "  records:\n"
        "  - demo\n"
        "  records_missing: []\n"
        "  enabled:\n"
        + "".join("  - pattern: '%s'\n    note: named by the record\n" % p for p in enabled)
        + "  excluded: []\n  exceptions: []\n",
        encoding="utf-8")
    (data / "authoritative_scope.yaml").write_text(
        "version: 1\nprograms: []\nnon_host_assets: []\npending_decision: []\n", encoding="utf-8")
    records = tmp_path / "programmes" / "demo"
    records.mkdir(parents=True)
    (records / "scope.json").write_text(json.dumps(
        {"slug": "demo", "in_scope_hosts": list(record_hosts), "out_of_scope_hosts": []}), encoding="utf-8")
    return data


def run(tmp_path, data, baseline, check=True):
    env = dict(os.environ, BB_SCOPE_DATA=str(data))
    cmd = [sys.executable, str(SCRIPT), "--approvals", str(data / "approvals.yaml"),
           "--records", str(tmp_path / "programmes"), "--out", str(tmp_path / "out.yaml"),
           "--third-state-baseline", str(baseline), "--records-ref", "test-ref"]
    if check:
        # --check also compares the build with the committed authority, and this fixture's stub authority names no
        # programme - a drift finding that has nothing to do with the third state. The pass case therefore runs the
        # writer, which is where a clean build has to exit 0.
        cmd.append("--check")
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=str(REPO))


def write_baseline(path, entries):
    path.write_text(json.dumps({"generated": "2026-12-19", "review_by": "2027-01-31", "entries": entries}),
                    encoding="utf-8")


def test_a_new_third_state_is_refused(tmp_path):
    data = tree(tmp_path)
    write_baseline(tmp_path / "base.json", [])
    result = run(tmp_path, data, tmp_path / "base.json")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "b.example.com" in result.stdout, result.stdout
    assert "neither enables nor excludes" in result.stdout


def test_a_baselined_state_passes(tmp_path):
    data = tree(tmp_path)
    write_baseline(tmp_path / "base.json", [{"programme": "demo", "host": "b.example.com",
                                             "reason": "stays off until the owner decides", "review": "2027-01-31"}])
    result = run(tmp_path, data, tmp_path / "base.json", check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    import yaml
    doc = yaml.safe_load((tmp_path / "out.yaml").read_text(encoding="utf-8"))
    demo = [p for p in doc["programs"] if p["id"] == "demo"][0]
    live = [h["pattern"] for h in demo["in_scope"]]
    assert live == ["a.example.com"], live


def test_an_entry_with_no_reason_is_refused(tmp_path):
    data = tree(tmp_path)
    write_baseline(tmp_path / "base.json", [{"programme": "demo", "host": "b.example.com", "review": "2027-01-31"}])
    result = run(tmp_path, data, tmp_path / "base.json")
    assert result.returncode == 1
    assert "carries no reason" in result.stdout


def test_an_entry_past_its_review_is_refused(tmp_path):
    data = tree(tmp_path)
    write_baseline(tmp_path / "base.json", [{"programme": "demo", "host": "b.example.com",
                                             "reason": "x", "review": "2026-01-01"}])
    result = run(tmp_path, data, tmp_path / "base.json")
    assert result.returncode == 1
    assert "past its review date" in result.stdout


def test_an_entry_that_is_no_longer_a_state_is_refused(tmp_path):
    data = tree(tmp_path, enabled=("a.example.com", "b.example.com"), record_hosts=("a.example.com", "b.example.com"))
    write_baseline(tmp_path / "base.json", [{"programme": "demo", "host": "b.example.com",
                                             "reason": "x", "review": "2027-01-31"}])
    result = run(tmp_path, data, tmp_path / "base.json")
    assert result.returncode == 1
    assert "no longer a third state" in result.stdout
