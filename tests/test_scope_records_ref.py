"""D-35: an authority cannot be written without naming the records it was built from.

A rebuild committed with `records_ref: unrecorded` asserts a provenance it does not have - the file looks like a
generated authority and cannot say which commit produced it, which is the same defect as a proof nothing downstream
reads. The write is refused without a ref, and `--check` refuses a committed authority that has none.

Both cases run the script: the refusal is the thing being tested.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "scope_build.py"


def tree(tmp_path, committed_ref="unrecorded"):
    data = tmp_path / "scope-data"
    data.mkdir()
    (data / "approvals.yaml").write_text(
        "programs:\n- id: demo\n  approved: true\n  live: true\n  status: approved\n"
        "  source: https://example.test/policy\n  required_headers: []\n  records:\n  - demo\n"
        "  records_missing: []\n  enabled:\n  - pattern: 'a.example.com'\n    note: named by the record\n"
        "  excluded: []\n  exceptions: []\n", encoding="utf-8")
    (data / "authoritative_scope.yaml").write_text(
        "version: 1\ngenerated:\n  records_ref: %s\nprograms: []\nnon_host_assets: []\npending_decision: []\n"
        % committed_ref, encoding="utf-8")
    (tmp_path / "base.json").write_text(json.dumps({"generated": "2026-12-19", "entries": []}), encoding="utf-8")
    rec = tmp_path / "programmes" / "demo"
    rec.mkdir(parents=True)
    (rec / "scope.json").write_text(json.dumps({
        "slug": "demo", "in_scope_hosts": ["a.example.com"], "assets": []}), encoding="utf-8")
    return data


def run(tmp_path, data, *extra):
    env = dict(os.environ, BB_SCOPE_DATA=str(data))
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--approvals", str(data / "approvals.yaml"),
         "--records", str(tmp_path / "programmes"), "--out", str(tmp_path / "out.yaml"),
         "--third-state-baseline", str(tmp_path / "base.json")] + list(extra),
        capture_output=True, text=True, env=env, cwd=str(REPO))


def test_a_write_without_a_ref_is_refused(tmp_path):
    data = tree(tmp_path)
    result = run(tmp_path, data)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "no --records-ref" in result.stdout
    assert not (tmp_path / "out.yaml").exists(), "nothing may be written when the ref is missing"


def test_a_write_with_a_ref_records_it(tmp_path):
    data = tree(tmp_path)
    result = run(tmp_path, data, "--records-ref", "abc1234")
    assert result.returncode == 0, result.stdout + result.stderr
    doc = yaml.safe_load((tmp_path / "out.yaml").read_text(encoding="utf-8"))
    assert doc["generated"]["records_ref"] == "abc1234"


def test_a_committed_authority_with_no_ref_fails_the_check(tmp_path):
    data = tree(tmp_path, committed_ref="unrecorded")
    result = run(tmp_path, data, "--records-ref", "abc1234", "--check")
    assert result.returncode == 1, result.stdout
    assert "cannot say which records state it came from" in result.stdout


def test_a_committed_authority_with_a_ref_does_not_fail_on_that_ground(tmp_path):
    data = tree(tmp_path, committed_ref="abc1234")
    result = run(tmp_path, data, "--records-ref", "abc1234", "--check")
    assert "cannot say which records state it came from" not in result.stdout
