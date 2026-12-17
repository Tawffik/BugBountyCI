"""The pre-AI fence gate: it asks whether the readers IN THE PATH wrote their reads, not whether the run has any.

Run 50057082301 stopped at this gate with 27,902 target URLs and no fence read. The gate was asking for a row only
two things can write - the model door, which runs inside the AI steps *after* this gate, and the recon stage, which
was off - so the question it asked could not have been answered by that run or by any run shaped like it. The tests
below pin the question that has an answer, the red that remains, and the sentence a green has to print so it is a
judgement rather than a bare pass.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import data_fence_gate  # noqa: E402
import model_door_audit  # noqa: E402

WORKFLOW = REPO / ".github" / "workflows" / "zero-track-hunter.yml"
ROUTED = {"steps": [], "through_door": 3, "direct": 0}


def read(kind="read_target", **extra):
    return {"kind": kind, **extra}


# ---------------------------------------------------------------- the run's own shape: red for the right reason


def test_a_recon_stage_that_ran_and_left_no_read_is_red():
    """The one red that survives: a fenced reader was in the path and wrote nothing."""
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=True, recon_outcome="success",
                               door_audit=ROUTED)
    assert v["ok"] is False
    assert v["reason_code"] == "recon_read_missing", v
    assert "recon" in v["detail"] and "read_target" in v["detail"], v


def test_a_recon_stage_that_was_asked_for_but_skipped_is_not_a_reader_in_the_path():
    """BB_RECON_STAGE=true with the step skipped is a reader that was never in the path; it owes no row."""
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=True, recon_outcome="skipped",
                               door_audit=ROUTED)
    assert v["ok"] is True, v


def test_a_recon_stage_that_ran_and_wrote_its_reads_is_green_and_says_how_many():
    v = data_fence_gate.pre_ai([read(host="www.ifood.com.br", request="GET /")], target_urls=27902,
                               recon_requested=True, recon_outcome="success", door_audit=ROUTED)
    assert v["ok"] is True, v
    assert "reads=1" in v["statement"], v


# ---------------------------------------------------------------- green is a statement, not a silence


def test_a_green_with_no_reader_states_the_rule_it_was_judged_by():
    """The defect this estate keeps finding: a gate that goes green without saying what it checked."""
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=False, recon_outcome="skipped",
                               door_audit=ROUTED)
    assert v["ok"] is True, v
    detail = v["detail"]
    assert "no reader in this path needed to write one" in detail, detail
    assert "all three model steps are routed through model_call.py" in detail, detail
    assert "model_door_audit --check" in detail, detail


def test_the_green_counts_the_steps_the_audit_actually_found():
    """The sentence names the number the audit measured, so a fourth model step cannot hide behind 'three'."""
    v = data_fence_gate.pre_ai([], target_urls=10, recon_requested=False, recon_outcome="skipped",
                               door_audit={"steps": [], "through_door": 4, "direct": 0})
    assert v["ok"] is True
    assert "all four model steps" in v["detail"], v["detail"]


def test_a_model_step_outside_the_door_is_red():
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=False, recon_outcome="skipped",
                               door_audit={"steps": [], "through_door": 2, "direct": 1})
    assert v["ok"] is False
    assert v["reason_code"] == "model_step_unrouted", v


def test_no_audit_at_all_is_red_not_green():
    """A gate that cannot run the routing check has not established routing; it may not pass on that."""
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=False, recon_outcome="skipped",
                               door_audit=None)
    assert v["ok"] is False
    assert v["reason_code"] == "model_step_unrouted", v


def test_an_audit_with_no_model_step_at_all_is_red_not_green():
    """Zero steps through the door means the audit read nothing - the same class as a summary that reports zero."""
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=False, recon_outcome="skipped",
                               door_audit={"steps": [], "through_door": 0, "direct": 0})
    assert v["ok"] is False
    assert v["reason_code"] == "model_step_unrouted", v


# ---------------------------------------------------------------- the proof: this run's shape now passes


def test_the_shape_of_run_50057082301_passes_and_says_why():
    """recon stage off, all three model steps routed through the door: the run that died at this gate proceeds."""
    rows = model_door_audit.audit(str(WORKFLOW))
    audit = {"steps": rows,
             "through_door": sum(1 for r in rows if r["verdict"] == "door"),
             "direct": sum(1 for r in rows if r["verdict"] != "door")}
    v = data_fence_gate.pre_ai([], target_urls=27902, recon_requested=False, recon_outcome="skipped",
                               door_audit=audit)
    assert v["ok"] is True, v
    assert v["statement"] == (
        "reads=0 target_urls=27902 verdict=proceed - no reader in this path needed to write one, and all three "
        "model steps are routed through model_call.py, checked by model_door_audit --check"), v["statement"]


# ---------------------------------------------------------------- the CLI the workflow runs


def test_the_cli_judges_a_run_and_exits_on_it(tmp_path, capsys):
    events = tmp_path / "meta" / "fence-events.jsonl"
    events.parent.mkdir(parents=True)
    events.write_text("", encoding="utf-8")
    audit = tmp_path / "door.json"
    audit.write_text(json.dumps(ROUTED), encoding="utf-8")
    urls = tmp_path / "urls" / "all.txt"
    urls.parent.mkdir(parents=True)
    urls.write_text("\n".join(f"https://www.example.com/{i}" for i in range(5)) + "\n", encoding="utf-8")
    rc = data_fence_gate.main(["--pre-ai", "--events", str(events), "--target-urls-file", str(urls),
                               "--recon-requested", "false", "--recon-outcome", "skipped",
                               "--door-audit", str(audit)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "no reader in this path needed to write one" in out


def test_the_cli_exits_1_when_a_reader_in_the_path_wrote_nothing(tmp_path):
    events = tmp_path / "meta" / "fence-events.jsonl"
    events.parent.mkdir(parents=True)
    events.write_text("", encoding="utf-8")
    audit = tmp_path / "door.json"
    audit.write_text(json.dumps(ROUTED), encoding="utf-8")
    rc = data_fence_gate.main(["--pre-ai", "--events", str(events), "--target-urls", "27902",
                               "--recon-requested", "true", "--recon-outcome", "success",
                               "--door-audit", str(audit)])
    assert rc == 1


# ---------------------------------------------------------------- the workflow has to ask this question


def _step_block(step_id: str) -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(f"id: {step_id}")
    start = text.rindex("\n      - name:", 0, start)
    nxt = text.find("\n      - name:", start + 10)
    return text[start:nxt if nxt != -1 else len(text)]


def test_the_pre_ai_step_runs_the_judgement_instead_of_grepping_for_any_read():
    block = _step_block("s_data_fence_pre_ai")
    assert "--pre-ai" in block, block
    assert "model_door_audit.py --check" in block, block
    assert "the AI phases do not run unfenced" not in block, "the old unsatisfiable refusal is still there"
    assert re.search(r"recon-outcome", block), "the gate is not told whether the recon step ran"


def test_the_gate_comment_no_longer_says_the_phases_call_urllib_in_their_heredocs():
    """The reason stopped being true on 2026-12-17; a reader who trusts it will re-derive the wrong fix."""
    block = _step_block("s_data_fence_pre_ai")
    assert "urllib inside their own heredocs" not in block, block
    assert "model_door_audit.py --check" in block, block
