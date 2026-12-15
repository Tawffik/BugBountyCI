#!/usr/bin/env python3
"""Replay the recorded fault transcripts through the real gate.

Each file in tests/fault_transcripts/ is one failing run: the input that produced
it, the stage that swallowed it, the state the run left behind, and the gate line
that should have fired. These tests rebuild that state in a temp directory and run
scripts/phase_gate.py against it. A transcript that is printed but never checked
is a screenshot; this is the check.

Regenerate the transcripts with:

    python3 tests/fault_injection/fault_inject.py \\
        --repo <clone of this repo> --out /tmp/fi --transcripts tests/fault_transcripts
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
TRANSCRIPTS = Path(__file__).resolve().parent / "fault_transcripts"
GATE = REPO / "scripts" / "phase_gate.py"
ALLOWLIST = REPO / ".github" / "phase_gate_allowlist.txt"

REQUIRED = ("id", "stage", "swallowed_by", "input",
            "expected_gate_exit", "expected_gate_line", "workflow_pin")

WORKFLOW = REPO / ".github" / "workflows" / "zero-track-hunter.yml"
GATE_STEP = "\U0001f6a6 Phase Failure Gate"


def workflow_pin() -> dict:
    """What a transcript depends on: the gate's body and the step ids it names."""
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["full_scan"]["steps"]
    gate = next(s for s in steps if s.get("name") == GATE_STEP)
    return {
        "gate_step_sha256": hashlib.sha256(gate.get("run", "").encode()).hexdigest(),
        "step_ids_sha256": hashlib.sha256(
            "\n".join(str(s.get("id", "")) for s in steps).encode()).hexdigest(),
    }


def transcript_paths() -> list[Path]:
    return sorted(TRANSCRIPTS.glob("*.json"))


def rebuild_state(t: dict, root: Path) -> tuple[Path, Path]:
    """Put the results tree back the way the failing run left it."""
    rd = root / "results" / "1-1"
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    for name, info in (t.get("phases") or {}).items():
        if isinstance(info, str):            # older transcripts carried only the status
            info = {"status": info, "detail": ""}
        (rd / "meta" / "phases" / f"{name}.json").write_text(json.dumps(
            {"phase": name, "status": info.get("status", ""),
             "detail": info.get("detail", "")}))
    (rd / "logs").mkdir(parents=True, exist_ok=True)
    failures = t.get("phase_failures")
    if failures is not None:                      # None means the file was absent
        (rd / "logs" / "phase_failures.txt").write_text(
            "".join(f"{line}\n" for line in failures))
    health = (t.get("health_overall") or "").strip()
    if health:
        (rd / "meta" / "pipeline_health.md").write_text(f"# health\n\n{health}\n")
    steps = root / "steps.json"
    steps.write_text(json.dumps(t.get("steps_context") or {}))
    return rd, steps


def run_gate(rd: Path, steps: Path) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(GATE), "--results-dir", str(rd), "--steps", str(steps)]
    if ALLOWLIST.exists():
        cmd += ["--allowlist", str(ALLOWLIST)]
    # The replay rebuilds the state that decides the PHASE verdicts. Check 5
    # compares a stage contract against a real run tree, and a rebuilt state is not
    # one, so the replay passes an empty contract and keeps measuring what it
    # recorded. The workflow always passes the real contract.
    cmd += ["--stage-io-contract", ""]
    return subprocess.run(cmd, capture_output=True, text=True)


@pytest.mark.parametrize("path", transcript_paths(), ids=lambda p: p.stem)
def test_transcript_names_its_evidence(path: Path) -> None:
    """A transcript without its three facts is not evidence."""
    t = json.loads(path.read_text())
    for field in REQUIRED:
        assert t.get(field) not in (None, "", {}), f"{path.name} is missing {field}"
    assert t["stage"].get("step_id"), f"{path.name} does not name the stage"
    assert t["input"].get("fault"), f"{path.name} does not name the input"
    assert "recorded_on" in t, f"{path.name} does not say where it was recorded"


@pytest.mark.parametrize("path", transcript_paths(), ids=lambda p: p.stem)
def test_transcript_still_matches_the_workflow(path: Path) -> None:
    """A transcript that does not pin its input is a claim about a run, not a test.

    The pin covers the gate step's body and the step ids, so an unrelated edit to
    the workflow does not trip it and a change that the replay actually depends on
    does. When it trips, the transcript is stale: regenerate it.
    """
    t = json.loads(path.read_text())
    pin = t.get("workflow_pin") or {}
    now = workflow_pin()
    changed = [k for k in now if pin.get(k) != now[k]]
    assert not changed, (
        f"{path.name} was recorded against a different workflow ({', '.join(changed)} "
        f"changed). The replay would otherwise be testing a workflow that no longer "
        f"exists. Regenerate: python3 tests/fault_injection/fault_inject.py "
        f"--repo <clone> --out /tmp/fi --transcripts tests/fault_transcripts")


@pytest.mark.parametrize("path", transcript_paths(), ids=lambda p: p.stem)
def test_transcript_replays_to_its_gate_line(path: Path, tmp_path: Path) -> None:
    """The recorded state still produces the recorded verdict and line."""
    t = json.loads(path.read_text())
    rd, steps = rebuild_state(t, tmp_path)
    cp = run_gate(rd, steps)

    assert cp.returncode == t["expected_gate_exit"], (
        f"{path.name}: gate exited {cp.returncode}, transcript recorded "
        f"{t['expected_gate_exit']}\n{cp.stdout}\n{cp.stderr}")
    assert t["expected_gate_line"] in cp.stdout, (
        f"{path.name}: gate did not say {t['expected_gate_line']!r}\n{cp.stdout}")
    # the transcript's own log of the gate must agree with the replay
    assert any(t["expected_gate_line"] in line for line in t.get("gate_stdout", [])), (
        f"{path.name}: the recorded gate output does not contain its own expected line")


def test_a_green_transcript_exists() -> None:
    """Without a green case the suite could pass by failing everything."""
    exits = [json.loads(p.read_text())["expected_gate_exit"] for p in transcript_paths()]
    assert 0 in exits, "no transcript records a clean run"
    assert any(e != 0 for e in exits), "no transcript records a failure"
