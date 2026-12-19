"""D-34: the record states what the programme's rules require, and the authority has to send it.

`scope_build.py` took `required_headers` from the approval and read the record's field nowhere, so a programme whose
record named a required header produced an authority that sent none of it - a non-compliant request, refused at the
door. The authority is what gets sent, so a requirement the approval does not carry is added from the record and named
in `required_headers_from_record`; where both carry a value and they differ, the approval's wins and the difference is
recorded in `required_headers_disagree` rather than silently dropped.

Every case runs the script: the thing being tested is what the generated authority contains.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "scope_build.py"


def tree(tmp_path, approval_headers, record_headers):
    data = tmp_path / "scope-data"
    data.mkdir()
    lines = ["programs:", "- id: demo", "  approved: true", "  live: true", "  status: approved",
             "  source: https://example.test/policy", "  required_headers:"]
    lines += ["  - %s" % json.dumps(h) for h in approval_headers] or ["  required_headers: []"]
    lines += ["  records:", "  - demo", "  records_missing: []", "  enabled:",
              "  - pattern: 'a.example.com'", "    note: named by the record", "  excluded: []", "  exceptions: []"]
    text = "\n".join(lines) + "\n"
    text = text.replace("  required_headers:\n  required_headers: []", "  required_headers: []")
    (data / "approvals.yaml").write_text(text, encoding="utf-8")
    (data / "authoritative_scope.yaml").write_text(
        "version: 1\nprograms: []\nnon_host_assets: []\npending_decision: []\n", encoding="utf-8")
    rec = tmp_path / "programmes" / "demo"
    rec.mkdir(parents=True)
    (rec / "scope.json").write_text(json.dumps({
        "slug": "demo", "in_scope_hosts": ["a.example.com"],
        "out_of_scope_hosts": [], "required_headers": record_headers}), encoding="utf-8")
    return data


def build(tmp_path, data):
    env = dict(os.environ, BB_SCOPE_DATA=str(data))
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--approvals", str(data / "approvals.yaml"),
         "--records", str(tmp_path / "programmes"), "--out", str(tmp_path / "out.yaml"),
         "--third-state-baseline", str(tmp_path / "base.json"), "--records-ref", "test-ref"],
        capture_output=True, text=True, env=env, cwd=str(REPO))
    assert result.returncode == 0, result.stdout + result.stderr
    return yaml.safe_load((tmp_path / "out.yaml").read_text(encoding="utf-8"))


def entry(doc):
    return [p for p in doc["programs"] if p["id"] == "demo"][0]


def test_a_header_only_the_record_names_reaches_the_authority(tmp_path):
    data = tree(tmp_path, [], ["X-Intigriti-Username"])
    demo = entry(build(tmp_path, data))
    assert "X-Intigriti-Username" in demo["required_headers"], demo["required_headers"]
    assert demo["required_headers_from_record"] == ["X-Intigriti-Username"]


def test_the_approval_s_value_wins_and_the_difference_is_recorded(tmp_path):
    data = tree(tmp_path, ["X-Intigriti-Username: 0xtefasoliman"],
                ["X-Intigriti-Username: someone-else"])
    demo = entry(build(tmp_path, data))
    assert "X-Intigriti-Username: 0xtefasoliman" in demo["required_headers"]
    assert "X-Intigriti-Username: someone-else" not in demo["required_headers"]
    assert demo["required_headers_disagree"], demo


def test_a_record_header_with_no_value_is_not_a_disagreement(tmp_path):
    data = tree(tmp_path, ["X-Intigriti-Username: 0xtefasoliman"], ["X-Intigriti-Username"])
    demo = entry(build(tmp_path, data))
    assert not demo.get("required_headers_disagree"), demo.get("required_headers_disagree")


def test_the_record_s_user_agent_is_sent_when_the_approval_names_none(tmp_path):
    data = tree(tmp_path, [], ["User-Agent: intigriti-0xtefasoliman"])
    demo = entry(build(tmp_path, data))
    assert demo["required_headers"] == ["User-Agent: intigriti-0xtefasoliman"]
    assert demo["user_agent_source"] == "programme"
