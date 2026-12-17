"""The stage-evidence instrument has to be able to say each of its four answers, and to say them correctly.

It was wrong twice on the real repo before it was right: it missed `phase_require(` and it did not follow a one-line
step into the script that holds the gate. Both mistakes made stages look ungoverned that were governed, so this test
plants one stage of each kind and one script-only gate, and checks the answer for each.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import stage_evidence  # noqa: E402


def _repo(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "tests" / "fault_transcripts").mkdir(parents=True)
    (tmp_path / "scripts").mkdir()
    stages = [
        {"id": "s_tested", "name": "tested", "outputs": [{"path": "out/tested.json", "enforce": "fail"}]},
        {"id": "s_pinned", "name": "pinned", "outputs": []},
        {"id": "s_script_gated", "name": "script gated", "outputs": [{"path": "out/report.md", "enforce": "fail"}]},
        {"id": "s_ungoverned", "name": "ungoverned", "outputs": [{"path": "out/nobody.json", "enforce": "fail"}]},
    ]
    (tmp_path / "docs" / "STAGE_IO_CONTRACT.json").write_text(json.dumps({"stages": stages}), encoding="utf-8")
    (tmp_path / ".github" / "workflows" / "zero-track-hunter.yml").write_text(
        "jobs:\n  a:\n    steps:\n"
        "      - name: tested\n        id: s_tested\n        run: |\n          phase_require_file out/tested.json\n"
        "      - name: pinned\n        id: s_pinned\n        run: |\n          echo hi\n"
        "      - name: script gated\n        id: s_script_gated\n        run: bash scripts/report.sh\n"
        "      - name: ungoverned\n        id: s_ungoverned\n        run: |\n          echo nothing required\n",
        encoding="utf-8")
    (tmp_path / "scripts" / "report.sh").write_text(
        'phase_require_file "$RD" report out/report.md "step ended without producing it"\n', encoding="utf-8")
    (tmp_path / "tests" / "test_tested.py").write_text("def test_it():\n    assert 's_tested'\n", encoding="utf-8")
    (tmp_path / "tests" / "fault_transcripts" / "one.json").write_text(
        json.dumps({"stage": {"step_id": "s_pinned"}}), encoding="utf-8")
    return tmp_path


def test_each_of_the_four_answers_is_reachable(tmp_path):
    result = stage_evidence.classify(_repo(tmp_path))
    kinds = {r["id"]: r["kind"] for r in result["rows"]}
    assert kinds == {"s_tested": "asserted", "s_pinned": "fault-pinned",
                     "s_script_gated": "gate-only", "s_ungoverned": "no-gate"}, kinds
    assert result["counts"] == {"asserted": 1, "fault-pinned": 1, "gate-only": 1, "no-gate": 1}


def test_a_gate_inside_the_script_a_step_calls_is_a_gate(tmp_path):
    # The mistake that made s_pipeline_health_report look ungoverned: the gate is in the script, not the step body.
    repo = _repo(tmp_path)
    result = stage_evidence.classify(repo)
    assert stage_evidence.declared_but_unnamed(repo, result) == [
        {"id": "s_ungoverned", "kind": "no-gate", "outputs": ["out/nobody.json"]}]
