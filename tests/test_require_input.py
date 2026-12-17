"""Every step that carries `if: always()` says what it read, and refuses when there was nothing.

One table over every spec, three states each: the input absent, present but empty, present with rows. The middle state
is the one that gets forgotten and it is the one run 50032674405 produced - six always() steps reported `done` on it.
"""
import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import require_input  # noqa: E402

SPECS = list(require_input.SPECS)


def _make(tmp_path, spec, state):
    """Build a results dir holding this spec's inputs in the requested state."""
    rd = tmp_path / "results"
    if state == "absent" and spec.inputs and spec.inputs[0][0] == ".":
        # the subject is the tree itself, so "absent" means the tree is not there
        return rd
    rd.mkdir()
    for rel, _minimum in spec.inputs:
        target = rd if rel == "." else rd / rel
        if state == "absent":
            continue
        if rel == ".":
            # the tree itself: a file inside it, or nothing
            if state == "rows":
                (rd / "some-artifact.txt").write_text("x\n", encoding="utf-8")
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("" if state == "empty" else "row\n" * 3, encoding="utf-8")
    return rd


@pytest.mark.parametrize("spec", SPECS, ids=[s.step for s in SPECS])
@pytest.mark.parametrize("state", ["absent", "empty", "rows"])
def test_each_spec_says_what_it_read_and_refuses_only_when_it_should(tmp_path, spec, state):
    rd = _make(tmp_path, spec, state)
    outcome, lines, records = require_input.check(str(rd), spec)
    if not spec.inputs:
        assert outcome == require_input.OK and lines and "no file input" in lines[0]
        assert records == []
        return
    assert lines, "every spec must print what it read"
    rel = spec.inputs[0][0]
    label = "the results tree" if rel == "." else rel
    assert any(label in line for line in lines), lines
    if state == "rows":
        assert outcome == require_input.OK and records == []
    elif spec.kind == require_input.OBSERVE:
        assert outcome == require_input.OK and records == []
    else:
        # nothing was produced and no producing stage promised any: a fact about the target, not a broken run
        assert outcome == require_input.NO_INPUT and records, (state, lines)
        assert records[0]["path"] == label
        assert records[0]["state"] == state
        assert str(records[0]["rows"]) in lines[0] or records[0]["rows"] == 0


@pytest.mark.parametrize("state,expected", [("absent", 3), ("empty", 3), ("rows", 0)])
def test_the_cli_exit_code_is_the_meaning(tmp_path, state, expected):
    spec = require_input.BY_STEP["s_export_agent_handoff"]
    rd = _make(tmp_path, spec, state)
    os.environ.pop("BBCI_REFUSE_ON_EMPTY", None)
    code = require_input.main(["--results-dir", str(rd), "--spec", spec.step])
    assert code == expected
    receipts = (rd / "logs" / "input-receipts.txt").read_text(encoding="utf-8")
    assert "live/live.txt" in receipts and "0 row(s)" in receipts or expected == 0
    if expected == 3:
        refusal = json.loads((rd / "meta" / "refusals" / f"{spec.step}.json").read_text(encoding="utf-8"))
        assert refusal["path"] == "live/live.txt" and refusal["state"] == state
        assert refusal["outcome"] == "no_input"


def test_an_observe_spec_records_an_empty_input_and_does_not_fail(tmp_path):
    spec = require_input.BY_STEP["count_findings"]
    rd = _make(tmp_path, spec, "empty")
    assert require_input.main(["--results-dir", str(rd), "--spec", spec.step]) == 0
    assert "nuclei/findings.jsonl 0 row(s) (empty)" in (rd / "logs" / "input-receipts.txt").read_text(encoding="utf-8")


def test_an_unknown_step_is_an_error_not_a_silent_pass(tmp_path):
    rd = tmp_path / "results"
    rd.mkdir()
    assert require_input.main(["--results-dir", str(rd), "--spec", "s_some_step_nobody_described"]) == 2


def test_the_switch_turns_the_refusal_into_a_record_without_turning_the_check_off(tmp_path, monkeypatch):
    spec = require_input.BY_STEP["s_export_agent_handoff"]
    rd = _make(tmp_path, spec, "empty")
    monkeypatch.setenv("BBCI_REFUSE_ON_EMPTY", "0")
    assert require_input.main(["--results-dir", str(rd), "--spec", spec.step]) == 0
    assert "live/live.txt 0 row(s) (empty)" in (rd / "logs" / "input-receipts.txt").read_text(encoding="utf-8")


def test_every_always_step_has_a_spec_and_a_call_or_is_named_as_unwired():
    """The table and the workflow have to agree: a step with `if: always()` and no spec is a step nobody has said what
    it reads, and a spec nobody calls is a table entry that does nothing."""
    import re
    text = (REPO / ".github/workflows/zero-track-hunter.yml").read_text(encoding="utf-8")
    lines = text.split("\n")
    starts = [i for i, l in enumerate(lines) if re.match(r"^      - name:", l)]
    always = []
    for k, st in enumerate(starts):
        en = starts[k + 1] if k + 1 < len(starts) else len(lines)
        block = lines[st:en]
        if not any(re.match(r"^        if:.*always\(\)", l) for l in block):
            continue
        sid = ""
        for l in block[:8]:
            m = re.match(r"^        id:\s*(\S+)\s*$", l)
            if m:
                sid = m.group(1)
                break
        always.append((sid, "\n".join(block)))
    # the two steps with no shell body cannot call a helper; they are named here rather than silently skipped
    no_shell = {"s_save_snapshot_cache", "s_upload_results_artifact"}
    # 20 on 2026-12-17: the context budget step joined the always() set, and it carries a spec and a call like the rest
    assert len(always) == 20, len(always)
    for sid, block in always:
        assert sid in require_input.BY_STEP, f"{sid} carries always() and has no spec"
        if sid in no_shell:
            assert "uses:" in block and "run:" not in block
            continue
        assert f"--spec {sid}" in block, f"{sid} has a spec but never calls it"


def test_a_producer_that_said_it_produced_rows_makes_the_empty_file_a_failure(tmp_path):
    """Red stays reserved for this: the upstream stage said it produced rows and the consumer's file has none."""
    spec = require_input.Spec("s_probe", require_input.REQUIRED, (("live/live.txt", 1),),
                              expect_from=("meta/phases/live_probe.json", "counts.live"))
    rd = tmp_path / "results"
    (rd / "meta" / "phases").mkdir(parents=True)
    (rd / "meta" / "phases" / "live_probe.json").write_text(json.dumps({"counts": {"live": 42}}), encoding="utf-8")
    (rd / "live").mkdir()
    (rd / "live" / "live.txt").write_text("", encoding="utf-8")
    outcome, lines, records = require_input.check(str(rd), spec)
    assert outcome == require_input.FAILURE
    assert records[0]["expected_rows"] == 42 and records[0]["outcome"] == "failure"
    assert "42" in records[0]["reason"]


def test_a_producer_that_said_zero_makes_the_empty_file_no_input(tmp_path):
    spec = require_input.Spec("s_probe", require_input.REQUIRED, (("live/live.txt", 1),),
                              expect_from=("meta/phases/live_probe.json", "counts.live"))
    rd = tmp_path / "results"
    (rd / "meta" / "phases").mkdir(parents=True)
    (rd / "meta" / "phases" / "live_probe.json").write_text(json.dumps({"counts": {"live": 0}}), encoding="utf-8")
    (rd / "live").mkdir()
    (rd / "live" / "live.txt").write_text("", encoding="utf-8")
    assert require_input.check(str(rd), spec)[0] == require_input.NO_INPUT
