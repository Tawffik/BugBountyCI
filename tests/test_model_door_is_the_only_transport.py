"""The door only counts if the phases use it, and the plan file only counts if it names every provider.

`scripts/model_door_audit.py` is the instrument: it reads the workflow and says, per step, whether the step calls
`model_call.call(` or carries its own provider hosts. A step that carries its own provider hosts is a step whose call
no gate at a step number can see, which is the defect this file exists to keep visible.
"""
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import model_call  # noqa: E402
import model_door_audit  # noqa: E402

WORKFLOW = REPO / ".github/workflows/zero-track-hunter.yml"

# The steps that still call a provider themselves. Empty on 2026-12-17: phase 1, phase 6 and the final report all go
# through the door. A step that appears in the audit and not here fails the test below.
STILL_DIRECT = {}


def test_phase_1_asks_the_door_and_carries_no_provider_url():
    rows = {r["step"]: r for r in model_door_audit.audit(str(WORKFLOW))}
    row = rows["s_ai_agent_phase_1_target_intelligence"]
    assert row["verdict"] == "door"
    assert row["door_calls"] >= 1
    assert row["provider_hosts"] == []


def test_all_three_model_calling_steps_go_through_the_door():
    rows = {r["step"]: r for r in model_door_audit.audit(str(WORKFLOW))}
    assert set(rows) == {"s_ai_agent_phase_1_target_intelligence", "s_ai_agent_phase_6_chain_analysis",
                         "s_ai_final_security_report"}, sorted(rows)
    for step, row in rows.items():
        assert row["verdict"] == "door", step
        assert row["provider_hosts"] == [], step


def test_every_step_that_still_calls_a_provider_is_one_the_repo_has_recorded():
    rows = {r["step"]: r for r in model_door_audit.audit(str(WORKFLOW))}
    direct = {k for k, v in rows.items() if v["verdict"] != "door"}
    assert direct == set(STILL_DIRECT), (
        f"steps calling a provider directly: {sorted(direct)}; recorded: {sorted(STILL_DIRECT)}. "
        f"A new one is a model call no gate can see; a routed one means this list is stale.")


def test_the_audit_check_is_red_while_any_step_calls_a_provider_itself():
    proc = subprocess.run([sys.executable, str(REPO / "scripts/model_door_audit.py"), "--check",
                           "--workflow", str(WORKFLOW)], capture_output=True, text=True)
    if STILL_DIRECT:
        assert proc.returncode == 1, proc.stdout + proc.stderr
        for step in STILL_DIRECT:
            assert step in proc.stderr, f"{step} not named in the audit's refusal"
    else:
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_the_plan_file_names_every_provider_the_door_can_choose():
    """A provider in the table whose host is not in scripts/model_providers.txt would be refused at runtime, on a real
    run, at the moment it was needed. The two lists are checked against each other here instead."""
    plan = {line.strip().lower() for line in
            (REPO / "scripts/model_providers.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")}
    hosts = {model_call.host_of(entry[1]) for entry in model_call.PROVIDERS}
    assert hosts - plan == set(), f"provider hosts missing from the plan file: {sorted(hosts - plan)}"
