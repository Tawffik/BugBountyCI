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


# A workflow that can write contents is allowed to stay active only if nothing fires it
# by itself and it cannot commit anything but evidence. The blanket ban this replaces was
# true until the transport landed: request.yml has to commit its own receipt, so "no active
# workflow writes contents" became a rule that would either delete the transport or be
# allowlisted into decoration. The invariant that matters is narrower and it is checkable.
MUTATING_ALLOWED_TRIGGERS = {"workflow_dispatch"}
MUTATING_ALLOWED_PREFIXES = ("evidence/",)


def contents_write_offences(text: str) -> list[str]:
    """Every reason a contents-writing workflow is not safe to keep active.

    Two facts per workflow: what can start it, and what it can commit. A dispatch-only
    workflow cannot fire by itself; a workflow whose `git add` targets are all under
    evidence/ cannot rewrite the code, the gates or the workflow it runs under.
    """
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"unparseable: {exc}"]
    if not isinstance(data, dict):
        return ["not a mapping"]
    on = data.get("on", data.get(True))
    triggers = set(on) if isinstance(on, dict) else ({on} if isinstance(on, str) else set())
    offences = []
    extra = sorted(triggers - MUTATING_ALLOWED_TRIGGERS)
    if extra:
        offences.append(f"triggered by {extra}; a contents writer must be dispatch-only")
    if re.search(r"git\s+commit\s+(?:-[A-Za-z]*a[A-Za-z]*|--all)\b", text):
        offences.append("git commit -a commits files it never named")
    for match in re.finditer(r"git\s+add\s+([^\n&|;]+)", text):
        for token in match.group(1).split():
            if token.startswith("-"):
                continue
            if token in (".", "./", "*", ":/") or not token.startswith(MUTATING_ALLOWED_PREFIXES):
                offences.append(f"commits {token}, which is outside evidence/")
    return offences


def test_active_workflows_cannot_write_contents():
    """Mutation workflows belong in _legacy_disabled, unless they are dispatch-only and
    evidence-only - and then the two facts that make them safe are asserted, not assumed."""
    offenders = []
    for path in ACTIVE:
        text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        perms = (data or {}).get("permissions") or {}
        if perms.get("contents") == "write":
            offenders += [f"{path.name}: {o}" for o in contents_write_offences(text)]
    assert not offenders, (
        "contents-writing workflows that are not dispatch-only and evidence-only:\n"
        + "\n".join(offenders))


def test_the_contents_write_rule_refuses_a_bad_workflow():
    """The planted cases. A rule that has never refused anything is decoration, and this
    one exists because the blanket version was about to be allowlisted instead of tested."""
    push_trigger = """
name: bad-push
on:
  push:
    branches: [main]
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: git add evidence/requests
"""
    commits_code = """
name: bad-code
on:
  workflow_dispatch:
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: |
          git add scripts/
          git commit -m x
"""
    commits_everything = """
name: bad-all
on:
  workflow_dispatch:
permissions:
  contents: write
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: |
          git commit -am x
"""
    assert contents_write_offences(push_trigger), "a push-triggered writer was accepted"
    assert contents_write_offences(commits_code), "a writer that commits scripts/ was accepted"
    assert contents_write_offences(commits_everything), "git commit -a was accepted"
    for name in ("request.yml", "sweep.yml"):
        path = WF / name
        if path.is_file():
            assert not contents_write_offences(path.read_text(encoding="utf-8")), (
                f"{name} is dispatch-only and evidence-only and must pass")


def test_main_workflow_secrets_declared_for_workflow_call():
    text = MAIN.read_text(encoding="utf-8")
    used = set(re.findall(r"secrets\.([A-Z0-9_]+)", text))
    block = re.search(r"\n    secrets:\n(.*?)\n    outputs:", text, re.S)
    assert block, "workflow_call secrets block missing"
    declared = set(re.findall(r"^      ([A-Z0-9_]+):", block.group(1), re.M))
    missing = sorted(used - declared - {"GITHUB_TOKEN"})
    assert not missing, f"secrets used but not declared: {missing}"


def test_payload_matches_committed_workflow():
    """A green here means the workflow and its embedded `_payload` agree. That is all it means.

    `assemble_workflow.py --check` compares two artefacts inside the same commit: zero-track-hunter.yml and the
    `_payload` regenerated from it. So this is a drift detector, and consistency is not correctness - a drifted pair
    can be re-drifted into agreement by regenerating against a workflow that is itself wrong. Nothing here shows that
    the payload describes what the workflow actually does; that is a parser-level proof and it does not exist yet
    (gap list, 2026-12-17). Read a green as "these two files were assembled together", never as "the payload is
    true".
    """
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


def test_the_workflow_and_the_contract_name_the_same_stages():
    """The contract is the thing that knows how many stages there are.

    A literal count drifts from the thing it counts, and when it drifts the failure says
    "expected 88" without saying what changed. This says which stage appeared or vanished.
    """
    sys.path.insert(0, str(REPO / "scripts"))
    import json

    import stage_io

    built = stage_io.build_contract(MAIN)
    committed = json.loads((REPO / "docs" / "STAGE_IO_CONTRACT.json").read_text(encoding="utf-8"))
    built_ids = [s["id"] for s in built["stages"]]
    committed_ids = [s["id"] for s in committed["stages"]]
    missing = [i for i in committed_ids if i not in built_ids]
    extra = [i for i in built_ids if i not in committed_ids]
    assert not missing and not extra, (
        "the workflow and the contract disagree about the stages:\n"
        f"  in the contract, not in the workflow: {missing}\n"
        f"  in the workflow, not in the contract: {extra}")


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
    assert steps, "the workflow has no steps"
    # No literal count. It was 84, then 88, then 87, then 88 again in a single day, and every
    # move cost a hand edit to a number a person has to remember. The contract is generated
    # from this workflow, so the honest assertion is that the two agree about which stages
    # exist: delete a step and this names the stage that vanished, without anyone regenerating
    # anything first.


def _steps(workflow: Path):
    data = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    for job in (data.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            yield step


def test_upload_gate_cannot_fail_silently():
    """H-14 and H-15: a run that produced nothing must not read green.

    The refusal step is the preflight that decides whether to upload at all, and the upload itself. If either is
    `continue-on-error`, a failure there uploads nothing and says nothing - the silent zero. And
    `if-no-files-found: warn` lets two empty paths succeed with no artifact behind them.
    """
    preflight = [s for s in _steps(MAIN) if s.get("id") == "artifact_preflight"]
    assert preflight, "the artifact preflight step is gone: nothing decides whether to upload"
    assert not preflight[0].get("continue-on-error"), (
        "the artifact preflight is continue-on-error: a failing preflight skips the upload and the run stays green")

    upload = [s for s in _steps(MAIN) if "upload-artifact" in str(s.get("uses", ""))]
    assert upload, "the results artifact upload is gone"
    for step in upload:
        assert not step.get("continue-on-error"), (
            "the artifact upload is continue-on-error: a failed upload leaves no artifact and no red run")
        assert step.get("with", {}).get("if-no-files-found") == "error", (
            "if-no-files-found is not error: empty paths succeed and the run carries no artifact")


def test_hunt_commit_is_dispatch_only_evidence_only_and_writes_a_locator():
    """D-18's fix: the hunter cannot commit its own results, so a separate workflow does, and it says where the
    original lives. The contents-write rule above already refuses the wrong triggers and the wrong add paths; this
    pins the part the rule cannot see - that the committed copy carries a locator back to the artifact it came from.
    """
    path = WF / "hunt-commit.yml"
    assert path.is_file(), "hunt-commit.yml is gone: nothing commits a hunt's results"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    on = data.get("on", data.get(True))
    triggers = set(on) if isinstance(on, dict) else {on}
    assert triggers == {"workflow_dispatch"}, "hunt-commit must stay dispatch-only: %s" % sorted(triggers)
    assert "run_id" in (on.get("workflow_dispatch") or {}).get("inputs", {}), (
        "no run_id input: the workflow cannot name the run whose artifact it commits")
    text = path.read_text(encoding="utf-8")
    assert "LOCATOR.md" in text, "no locator: a committed copy that cannot say where the original lives is a dead end"
    assert "retention" in text.lower(), "the locator does not state the artifact's retention"
    assert "gh run download" in text, "nothing downloads the run's artifact"
