"""Workflow hygiene tests.

These are intentionally offline and fast: parse YAML, inspect action pins,
check the payload/recovery artifact, and enforce the "no self-modifying main"
rule. `actionlint` runs separately in CI.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
WF = REPO / ".github" / "workflows"
ACTIVE = sorted(WF.glob("*.yml")) + sorted(WF.glob("*.yaml"))
MAIN = WF / "zero-track-hunter.yml"

DEPRECATED_ACTIONS = {
    "actions/checkout@v4",
    "actions/setup-python@v5",
    "actions/setup-go@v5",
    "actions/upload-artifact@v4",
    "actions/cache@v4",
    "actions/cache/save@v4",
    "actions/cache/restore@v4",
}


def test_every_active_workflow_parses():
    assert ACTIVE
    for path in ACTIVE:
        with path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        assert isinstance(data, dict), f"{path} did not parse to a mapping"


def test_no_deprecated_action_pins():
    offenders = []
    for path in ACTIVE:
        text = path.read_text(encoding="utf-8")
        for pin in DEPRECATED_ACTIONS:
            if pin in text:
                offenders.append(f"{path.name}: {pin}")
    assert not offenders, "deprecated action pins:\n" + "\n".join(offenders)


def test_active_workflows_cannot_write_contents():
    """Mutation workflows belong in _legacy_disabled, not active CI."""
    for path in ACTIVE:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        perms = data.get("permissions") or {}
        assert perms.get("contents") != "write", f"{path.name} can write contents"


def test_main_workflow_secrets_declared_for_workflow_call():
    text = MAIN.read_text(encoding="utf-8")
    used = set(re.findall(r"secrets\.([A-Z0-9_]+)", text))
    block = re.search(r"\n    secrets:\n(.*?)\n    outputs:", text, re.S)
    assert block, "workflow_call secrets block missing"
    declared = set(re.findall(r"^      ([A-Z0-9_]+):", block.group(1), re.M))
    missing = sorted(used - declared - {"GITHUB_TOKEN"})
    assert not missing, f"secrets used but not declared: {missing}"


def test_payload_matches_committed_workflow():
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "assemble_workflow.py"), "--check"],
        cwd=str(REPO), capture_output=True, text=True,
    )
    assert proc.returncode == 0, (
        "workflow payload drift; regenerate _payload from the current workflow\n"
        + proc.stdout + proc.stderr
    )


def test_actionlint_custom_runner_config_exists():
    cfg = REPO / ".github" / "actionlint.yaml"
    assert cfg.is_file()
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    labels = data["self-hosted-runner"]["labels"]
    assert "sengi" in labels


def test_main_workflow_has_concurrency_and_timeout():
    data = yaml.safe_load(MAIN.read_text(encoding="utf-8"))
    assert data.get("concurrency", {}).get("group")
    job = data["jobs"]["full_scan"]
    assert job.get("timeout-minutes")


def test_legacy_mutation_workflows_are_disabled():
    legacy = WF / "_legacy_disabled"
    for name in (
        "apply-pipeline-fixes.yml",
        "restore-zero-track.yml",
        "publish-sra.yml",
        "publish-sra-full.yml",
    ):
        assert (legacy / name).is_file(), f"{name} should live in _legacy_disabled"
        assert not (WF / name).exists(), f"{name} must not be active"


def test_the_workflow_is_still_a_workflow():
    """Four assertions on shape, because a YAML parse is not a structure check.

    A commit on this branch rebuilt zero-track-hunter.yml from its step blocks and deleted
    everything above the first step - name, on, permissions, concurrency, env, defaults and
    the jobs key itself. The file parsed as YAML, so every check that only asked "does it
    parse" passed. It was a list of 84 steps with no workflow around it, and GitHub would
    have rejected it as invalid. The runner noticed because it reads jobs.full_scan and got
    a list; that observation belongs in a test, not in one person's run.
    """
    data = yaml.safe_load(MAIN.read_text(encoding="utf-8"))
    assert isinstance(data, dict), (
        "the workflow file is a %s, not a mapping - its header has been deleted"
        % type(data).__name__)
    # yaml 1.1 reads a bare `on:` key as the boolean True, so accept either spelling
    for key in ("name", "permissions", "concurrency", "env", "jobs"):
        assert key in data, "the workflow has no %r key - the header is incomplete" % key
    assert ("on" in data) or (True in data), "the workflow has no trigger key - the header is incomplete"
    assert isinstance(data["jobs"], dict), "jobs is a %s, not a mapping" % type(data["jobs"]).__name__
    assert list(data["jobs"]) == ["full_scan"], "jobs changed: %s" % list(data["jobs"])
    steps = data["jobs"]["full_scan"]["steps"]
    # 84 at the time this test was written; 85 when Vulnerable Components became a stage; 86 when the
    # recon stage (S2+S3) became one step instead of nine that each left a file behind; 87 when the scope
    # records became a provisioning step of their own, before scope verification; 88 when the
    # information-disclosure phase got a step of its own that writes not_applicable when
    # ENABLE_GIT_EXPOSURE is off, so a skipped scan stops leaving an absent phase file that the
    # gate could not tell apart from a stage that ran and died.
    # A change here is meant to be a decision someone makes in a diff, not a drift.
    assert len(steps) == 88, "step count changed: %d, expected 88" % len(steps)
