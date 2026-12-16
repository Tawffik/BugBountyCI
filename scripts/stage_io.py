#!/usr/bin/env python3
"""stage_io.py — declared stage inputs/outputs, the gate that enforces them, and the
documents generated from them.

Why this exists
---------------
On run 49539146847 `urls/all.txt` was declared, was written with 661 URLs at
12:40:42 (the step's own phase record says `urls=661`), and was 0 bytes at 13:07
when the report read it. Every stage downstream of it then printed a zero that
looked like a clean target. Nothing in the run compared what a stage SAYS it
produces against what is on disk when the run ends.

This module makes that comparison the run's own business:

  emit   builds a contract — for every stage, the files it declares as outputs and
         the files it declares as inputs, each output's expectation (`present` or
         `nonempty`) and the evidence for that expectation, and for every input the
         stage that writes it. Generated from the workflow; the artifact of a real
         run is used only as evidence, never as the contract's source of truth.
  check  the gate. At the end of a run it compares the contract against the results
         tree and fails when a stage declares an output that is absent, when a stage
         reported a positive count for an output that is now empty, when a stage
         reads a file a LATER stage writes, or when a stage reads a file nobody
         writes and still reported ok.
  docs   writes docs/STAGE_TABLE.md (every stage, four facts from a real run) and
         docs/DATAFLOW_STAGES.md (input -> output -> consumer, with the gaps).

What is generated and what is not
---------------------------------
Everything in the contract is extracted: stage order and ids from the workflow,
declared writes/reads from the steps' own run blocks and the helper scripts they
call, expectations from the stage's phase record and statements log, producers from
first-writer order. Nothing in it is typed by hand. Two things cannot be extracted
and are marked in the generated documents as HAND:

  * a reader that builds its path through a variable chain the extractor cannot
    follow is recorded as `writer_unresolved` (the file exists, so a writer exists,
    but no stage could be named) and is NOT gated — it is reported;
  * a stage whose work happens inside a `uses:` action has no readable shell, so it
    has no declared IO at all and appears in the table with "no declared IO".

The extractor's blind spots are the same ones scripts/build_dataflow.py documents.
This file reuses that extractor rather than growing a second, differently-wrong one.

Usage
-----
    # regenerate the contract + both documents from the workflow and one run
    python3 scripts/stage_io.py emit \
        --workflow .github/workflows/zero-track-hunter.yml \
        --artifact /tmp/art/results/49539146847-39 \
        --steps /tmp/jobs.json \
        --contract docs/STAGE_IO_CONTRACT.json \
        --run-id 49539146847 --commit fb2061c

    # the gate (called by scripts/phase_gate.py at the end of every run)
    python3 scripts/stage_io.py check --results-dir results/123-4 \
        --contract docs/STAGE_IO_CONTRACT.json

    # the documents alone
    python3 scripts/stage_io.py docs --artifact /tmp/art/results/123-4 \
        --contract docs/STAGE_IO_CONTRACT.json
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

sys.path.insert(0, str(Path(__file__).resolve().parent))

SCHEMA = "bugbountyci.stage_io.v1"

# Paths a stage may read without any stage writing them: the repository's own
# inputs. A file that exists in the checkout is seeded; one that does not is a
# phantom the gate can report.
SEED_PREFIXES = ("scope/", "config/", "pipeline/", "docs/", "schemas/", ".github/")

# Statuses that mean "this stage never got to do its work". A stage in one of
# these states is not failed for a missing output: the stage said so itself.
NOT_RUN_STATUSES = {
    "skipped",
    "skipped_starved",
    "not_configured",
    "cancelled",
    "not_run",
    "deferred",
}

_COUNT_PAIR = re.compile(r"([a-z0-9_]{2,40})=(\d{1,9})")


# ---------------------------------------------------------------------------
# Workflow reading
# ---------------------------------------------------------------------------

_PHASE_BEGIN = re.compile(r'phase_begin\s+"?\$RD"?\s+"([a-z0-9_]+)"')
_PHASE_STATUS = re.compile(r'write_phase_status\s+"?\$RD"?\s+"([a-z0-9_]+)"')
_PHASE_STATEMENT = re.compile(r'phase_statement\s+"?\$RD"?\s+"([a-z0-9_]+)"')
_SCRIPT_REF = re.compile(r'\b((?:scripts|pipeline)/[A-Za-z0-9_./\-]+\.(?:py|sh))\b')


def _first_phase(text: str) -> str | None:
    best = None
    for rx in (_PHASE_BEGIN, _PHASE_STATUS, _PHASE_STATEMENT):
        m = rx.search(text)
        if m and (best is None or m.start() < best[0]):
            best = (m.start(), m.group(1))
    return best[1] if best else None


def _phase_for_step(run: str, root: Path | None) -> tuple[str | None, str | None]:
    """The phase a step reports under, and where that was found.

    A step that runs `bash scripts/url_collection.sh` declares its phase inside the
    helper, not in its run block. Looking only at the run block made the whole URL
    collection stage phase-less in the contract, which is how `urls/all.txt` was
    recorded as "present" instead of "the stage reported urls=661 for this file".
    """
    found = _first_phase(run)
    if found:
        return found, "workflow"
    if root is None:
        return None, None
    for ref in _SCRIPT_REF.findall(run):
        path = root / ref
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = _first_phase(text)
        if found:
            return found, ref
    return None, None


def workflow_steps(workflow_path: Path, root: Path | None = None) -> list[dict]:
    """Every step in workflow order, with the id and shell a contract needs."""
    if yaml is None:  # pragma: no cover
        raise RuntimeError("PyYAML is required: pip install pyyaml")
    doc = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    steps: list[dict] = []
    for job_name, job in (doc.get("jobs") or {}).items():
        for step in (job or {}).get("steps") or []:
            run = step.get("run") or ""
            phase, phase_source = _phase_for_step(run, root)
            steps.append(
                {
                    "order": len(steps),
                    "id": step.get("id") or f"{job_name}_step{len(steps)}",
                    "name": (step.get("name") or "").strip(),
                    "run": run,
                    "uses": step.get("uses"),
                    "phase": phase,
                    "phase_source": phase_source,
                    "continue_on_error": bool(step.get("continue-on-error", False)),
                }
            )
    return steps


def declared_io(workflow_path: Path) -> dict[int, tuple[set[str], set[str]]]:
    """Per step order: (reads, writes) as results-relative leaf paths.

    Reuses scripts/build_dataflow.py so the workflow, its helper scripts and the
    extractor's known blind spots stay one implementation, not two.
    """
    from build_dataflow import scan_workflow  # local import: repo path set above

    flow = scan_workflow(workflow_path, workflow_path.resolve().parents[2])
    out: dict[int, tuple[set[str], set[str]]] = {}
    for i, step in enumerate(flow.steps):
        out[i] = (set(step.reads), set(step.writes))
    return out


def _is_output_path(path: str) -> bool:
    if not path or path.endswith("/") or "/" not in path:
        return False
    # meta/phases/<x>.json is the stage's own report channel, gated by
    # scripts/phase_gate.py. Declaring it here too would count one fact twice and
    # let a stage satisfy one check with the other's file.
    if path.startswith(("logs/", ".tmp/", ".previous_snapshot/", "meta/phases/")):
        return False
    return "." in Path(path).name


def _is_input_path(path: str) -> bool:
    return _is_output_path(path)


# ---------------------------------------------------------------------------
# Artifact / results-tree reading
# ---------------------------------------------------------------------------

def artifact_index(root: Path) -> dict[str, dict]:
    """{relative path: {bytes, lines}} for every file in a results tree."""
    index: dict[str, dict] = {}
    if not root.exists():
        return index
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        try:
            size = p.stat().st_size
        except OSError:
            continue
        lines = 0
        if size:
            try:
                with p.open("rb") as fh:
                    lines = sum(1 for _ in fh)
            except OSError:
                lines = 0
        index[rel] = {"bytes": size, "lines": lines}
    return index


def phase_records(root: Path) -> dict[str, dict]:
    recs: dict[str, dict] = {}
    pdir = root / "meta" / "phases"
    if not pdir.is_dir():
        return recs
    for f in sorted(pdir.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            recs[f.stem] = {"phase": f.stem, "status": "malformed", "detail": "unreadable"}
            continue
        if isinstance(data, dict):
            recs[str(data.get("phase") or f.stem)] = data
        else:
            recs[f.stem] = {"phase": f.stem, "status": "malformed", "detail": "not an object"}
    return recs


def statement_messages(root: Path) -> dict[str, str]:
    """{phase: last message} from logs/statements.log.

    Some stages report through phase_statement instead of a phase record (the tool
    chain checks do). Their row must show what they said, not "ABSENT".
    """
    out: dict[str, str] = {}
    log = root / "logs" / "statements.log"
    if not log.exists():
        return out
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1]:
            out[parts[1]] = parts[2].strip()
    return out


def statement_counts(root: Path) -> dict[str, dict[str, int]]:
    """{phase: {key: n}} from logs/statements.log - what each stage said it produced."""
    out: dict[str, dict[str, int]] = {}
    log = root / "logs" / "statements.log"
    if not log.exists():
        return out
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(" ", 2)
        if len(parts) < 3:
            continue
        phase, msg = parts[1], parts[2]
        for key, val in _COUNT_PAIR.findall(msg):
            if int(val) <= 0:
                continue
            out.setdefault(phase, {})
            out[phase][key] = max(out[phase].get(key, 0), int(val))
    return out


def _phase_counts(rec: dict) -> dict[str, int]:
    """Positive counts a phase record states, flattened out of detail/counts."""
    counts: dict[str, int] = {}
    detail = rec.get("detail")
    if isinstance(detail, str):
        for key, val in _COUNT_PAIR.findall(detail):
            counts[key] = max(counts.get(key, 0), int(val))
    for src in (rec.get("counts"), rec.get("by_stage")):
        if isinstance(src, dict):
            for key, val in src.items():
                if isinstance(val, int):
                    counts[str(key)] = max(counts.get(str(key), 0), val)
    return {k: v for k, v in counts.items() if v > 0}


# A stage that states a count for an aggregate file names it by the directory it
# collects into (`urls=661` for `urls/all.txt`). No other stem gets that treatment:
# `urls/gau.txt` must not inherit a count of 661 that belongs to the merge.
AGGREGATE_STEMS = {"all", "combined", "merged", "total", "union"}


def _count_key_for(path: str) -> set[str]:
    """The names a stage could use to state a count of `path`.

    `urls/all.txt` is counted as `all` (its stem) or `urls` (its directory), which is
    how `url_collection` states `urls=661`. `urls/gau.txt` is only ever `gau`.
    """
    p = Path(path)
    keys = {p.stem}
    if p.stem in AGGREGATE_STEMS and p.parent.name not in ("", "results"):
        keys.add(p.parent.name)
    return keys


# ---------------------------------------------------------------------------
# Contract
# ---------------------------------------------------------------------------

def build_contract(
    workflow_path: Path,
    artifact: Path | None = None,
    run_id: str | None = None,
    commit: str | None = None,
    steps_json: Path | None = None,
) -> dict:
    root = workflow_path.resolve().parents[2]
    steps = workflow_steps(workflow_path, root)
    io = declared_io(workflow_path)
    artifact = artifact or Path("/nonexistent")
    index = artifact_index(artifact)
    phases = phase_records(artifact)
    stated = statement_counts(artifact)
    statement_last = statement_messages(artifact)
    run_steps = _run_step_outcomes(steps_json)

    writers: dict[str, list[int]] = {}
    for step in steps:
        reads, writes = io.get(step["order"], (set(), set()))
        for w in sorted(writes):
            writers.setdefault(w, []).append(step["order"])
    writers_by_name: dict[str, list[int]] = {}
    for path, orders in sorted(writers.items()):
        writers_by_name.setdefault(Path(path).name, []).extend(orders)
    # A hand-added output is a writer too. Without this the contract knows the file is
    # produced but the input side still calls every read of it a phantom read, which
    # is how a stage reading its own optional output got reported as reading a file
    # nobody writes.
    for step in steps:
        for path in HAND_OUTPUTS.get(step["id"], []):
            if step["order"] not in writers.setdefault(path, []):
                writers[path].append(step["order"])
            writers_by_name.setdefault(Path(path).name, []).append(step["order"])

    stages = []
    for step in steps:
        reads, writes = io.get(step["order"], (set(), set()))
        phase = step["phase"]
        rec = phases.get(phase or "", {})
        counts = _phase_counts(rec) if rec else {}
        for key, val in (stated.get(phase or "", {}) or {}).items():
            counts[key] = max(counts.get(key, 0), val)

        outputs = []
        for path in sorted(w for w in writes if _is_output_path(w)):
            info = index.get(path)
            keys = _count_key_for(path) & set(counts)
            if keys:
                key = sorted(keys)[0]
                evidence = f"{phase} states {key}={counts[key]}"
                expect, enforce, verified = "nonempty", "fail", True
            elif info is not None:
                evidence = f"present in run {run_id or 'n/a'} ({info['bytes']} bytes)"
                expect, enforce, verified = "present", "fail", True
            else:
                evidence = f"not seen in run {run_id or 'n/a'}"
                expect, enforce, verified = "present", "warn", False
            outputs.append(
                {
                    "path": path,
                    "expect": expect,
                    "enforce": enforce,
                    "verified": verified,
                    "source": "workflow",
                    "evidence": evidence,
                    "last_run": info or {"bytes": 0, "lines": 0, "absent": True},
                }
            )

        # Hand-added outputs for stages whose path idiom the extractor cannot follow.
        for path in HAND_OUTPUTS.get(step["id"], []):
            if any(o["path"] == path for o in outputs):
                continue
            info = index.get(path)
            outputs.append(
                {
                    "path": path,
                    "expect": "present",
                    "enforce": "fail" if info is not None else "warn",
                    "verified": info is not None,
                    "source": "hand",
                    "evidence": (
                        f"hand: present in run {run_id or 'n/a'} ({info['bytes']} bytes)"
                        if info is not None
                        else f"hand: not seen in run {run_id or 'n/a'}"
                    ),
                    "last_run": info or {"bytes": 0, "lines": 0, "absent": True},
                }
            )

        inputs = []
        for path in sorted(r for r in reads if _is_input_path(r)):
            exact = writers.get(path) or []
            by_name = [] if exact else (writers_by_name.get(Path(path).name) or [])
            orders = exact or by_name
            info = index.get(path)
            seeded = (root / path).exists() or path.startswith(SEED_PREFIXES)
            if step["order"] in orders:
                # The step writes and reads the same file. That is one stage's own
                # internal order, not a handoff between two stages, and failing it as
                # one would fail every stage that builds a file and then reads it.
                kind, producer = "intra_stage", step["id"]
            elif by_name:
                # Matched on the file's name only, in another directory. build_dataflow
                # cannot follow the consumer's directory, so this is a guess - reported
                # and never fatal. smart-fuzzing/interesting.txt is not
                # live/interesting.txt, and the basename fallback used to say it was.
                kind, producer = "handoff_by_name", steps[min(by_name)]["id"]
            elif orders and not all(o > step["order"] for o in orders):
                kind, producer = "handoff", steps[min(orders)]["id"]
            elif orders:
                kind, producer = "order_violation", steps[min(orders)]["id"]
            elif seeded:
                kind, producer = "seeded", None
            elif info is not None:
                kind, producer = "writer_unresolved", None
            else:
                kind, producer = "phantom", None
            # An input is enforced only where this stage's own record claims a count
            # for it. Without that, "reads a file nobody writes" cannot be told apart
            # from a reader that tolerates a missing file - which most of them do,
            # deliberately - and failing every such stage would fail every run.
            counted = sorted(_count_key_for(path) & set(counts))
            inputs.append(
                {
                    "path": path,
                    "producer": producer,
                    "kind": kind,
                    "enforce": "fail" if counted and kind in ("phantom", "order_violation") else "warn",
                    "evidence": (f"{phase} states {counted[0]}={counts[counted[0]]}" if counted else ""),
                    # The number this stage's own record claims for this input, or None.
                    # check --strict-handoffs uses it to tell "read an empty file and
                    # reported a count" (a contradiction) from "read an empty file and
                    # said so" (a result).
                    "counted": counts[counted[0]] if counted else None,
                    "last_run": info or {"bytes": 0, "lines": 0, "absent": True},
                }
            )

        stages.append(
            {
                "order": step["order"],
                "id": step["id"],
                "name": step["name"],
                "phase": phase,
                "phase_source": step.get("phase_source"),
                "continue_on_error": step["continue_on_error"],
                "has_shell": bool(step["run"]),
                "uses": step["uses"],
                "run": {
                    "status": (rec or {}).get("status"),
                    "detail": (rec or {}).get("detail"),
                    "statement": statement_last.get(phase or ""),
                    "conclusion": run_steps.get(step["name"]),
                },
                "outputs": outputs,
                "inputs": inputs,
            }
        )

    # Consumers: the first later stage that reads each produced path.
    for stage in stages:
        for out in stage["outputs"]:
            consumer = None
            for later in stages[stage["order"] + 1 :]:
                if any(i["path"] == out["path"] for i in later["inputs"]):
                    consumer = later["id"]
                    break
            out["consumer"] = consumer

    return {
        "schema": SCHEMA,
        "generated_at": datetime.date.today().isoformat(),
        "generated_from": {
            "workflow": str(workflow_path).replace(str(root) + "/", ""),
            "run_id": run_id,
            "commit": commit,
            "artifact": str(artifact) if artifact.exists() else None,
        },
        # Whether the run's own steps payload was available when this contract was built. A
        # stage missing from a payload that exists did not run; a stage with no payload at all is
        # unknown, and unknown must not be read as "did not run" - that would switch the whole
        # gate off for every caller that checks a tree without a steps payload (2026-12-16).
        "run_steps_provided": bool(run_steps),
        "stages": stages,
    }


def _run_step_outcomes(steps_json: Path | None) -> dict[str, str]:
    """{step id: conclusion} from a saved GitHub steps/jobs payload, if given."""
    if not steps_json or not Path(steps_json).exists():
        return {}
    try:
        data = json.loads(Path(steps_json).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    out: dict[str, str] = {}
    if isinstance(data, dict) and "jobs" in data:
        for job in data.get("jobs") or []:
            for step in job.get("steps") or []:
                name = str(step.get("name") or "")
                if name:
                    out[name] = str(step.get("conclusion") or "")
    return out


def conclusion_for(contract_stage: dict, run_steps: dict[str, str]) -> str | None:
    """The run's own verdict for a stage, matched by step name."""
    if not run_steps:
        return None
    name = contract_stage.get("name") or ""
    for key, val in run_steps.items():
        if key.strip() == name.strip():
            return val
    return None


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------

def _status_of(stage: dict) -> str:
    return str((stage.get("run") or {}).get("status") or "").lower()


def _ran_in_this_tree(stage: dict, phases: dict, require_evidence: bool) -> bool:
    """Whether THIS results tree records the stage running.

    The contract's own `run.status` is a snapshot from whenever the contract was generated, and
    reading it as evidence about this tree is how a stage that never started was judged to have
    run (2026-12-16, defect 17b). Evidence here means a phase record in this tree, or the run's own
    step conclusion. With `require_evidence` the answer is no when neither exists.
    """
    rec = phases.get(str(stage.get("phase") or "")) or {}
    status = str(rec.get("status") or "").lower()
    if status in NOT_RUN_STATUSES:
        return False
    conclusion = str((stage.get("run") or {}).get("conclusion") or "").lower()
    if conclusion in ("skipped", "cancelled"):
        return False
    if status or conclusion:
        return True
    return not require_evidence


def _stage_ran(stage: dict, steps_provided: bool = False) -> bool:
    """Did this stage run? Only a record of it running counts as yes (2026-12-16).

    Until tonight the answer fell back to yes: any status not in NOT_RUN_STATUSES was "ran", and a
    stage with no phase record and no step outcome has an empty status, so the gate demanded the
    outputs of stages that never started. It showed in the fault harness, where only the step under
    test is in the steps context, as "s_subdomain_enumeration declares subdomains/amass.txt as an
    output; the file is absent at the end of the run" - a contradiction the run could not have
    produced. Silence is not a record: a stage runs when a phase record says so, or when the run's
    own steps payload gives it a conclusion other than skipped or cancelled.
    """
    status = _status_of(stage)
    if status in NOT_RUN_STATUSES:
        return False
    conclusion = str((stage.get("run") or {}).get("conclusion") or "").lower()
    if conclusion in ("skipped", "cancelled"):
        return False
    if not status and not conclusion and steps_provided:
        return False
    return True


def check_stage_io(
    results_dir: str | Path, contract: dict, strict_handoffs: bool = False
) -> tuple[list[str], list[str], dict]:
    """Compare the contract against a finished results tree.

    Returns (failures, warnings, summary). A failure is a contradiction the run can
    prove about itself; a warning is a declaration the reference run never confirmed
    (the extractor may have invented the path, or the stage may never have reached
    it). Warnings are written to meta/stage_io.json and the health report and do not
    fail the run: a gate that fails on its own uncertainty is a gate people switch
    off, and that is how the all.txt defect survived.

    `strict_handoffs` makes the handoff edges fatal too: a stage that ran and read a
    path no stage writes, a stage that read a file a later stage writes, a handoff
    whose producer left nothing behind, and a stage that read a 0-byte file while its
    own record claimed a count. Those are the four shapes of "the next stage read
    what this one did not write", and until this flag they were all warnings. The
    flag is opt-in while the contract still has unattributed reads (the extractor's
    own blind spots), so the first runs can be triaged rather than turned red.
    """
    rd = Path(results_dir)
    steps_provided = bool(contract.get("run_steps_provided"))
    index = artifact_index(rd)
    phases = phase_records(rd)
    failures: list[str] = []
    warnings: list[str] = []
    checked_outputs = checked_inputs = 0
    handoff_failures = 0
    # Paths whose producer already declares them and will fail on its own if they are
    # absent. Failing the consumer as well would report one missing file twice and
    # make the strict count read larger than the number of broken handoffs.
    enforced_absent = {
        out["path"]
        for s in contract.get("stages") or []
        for out in s.get("outputs") or []
        if out.get("enforce") == "fail"
    }
    # One missing file is one broken handoff, however many stages read it. Collected
    # here and reported once, naming every reader, so the count of strict failures is
    # the number of broken handoffs and not the number of downstream stages.
    missing_handoffs: dict[str, dict] = {}

    for stage in contract.get("stages") or []:
        # The run's own phase record is fresher than the contract's snapshot.
        rec = phases.get(stage.get("phase") or "", {}) or {}
        stage = json.loads(json.dumps(stage))
        if rec:
            stage.setdefault("run", {})
            stage["run"]["status"] = rec.get("status", stage["run"].get("status"))
            stage["run"]["detail"] = rec.get("detail", stage["run"].get("detail"))

        ran = _stage_ran(stage, steps_provided)
        ran_outputs = _ran_in_this_tree(stage, phases, require_evidence=True)
        status = _status_of(stage) or "no phase record"
        for out in stage.get("outputs") or []:
            path = out["path"]
            info = index.get(path)
            if not ran_outputs:
                continue
            checked_outputs += 1
            if info is None:
                msg = (
                    f"{stage['id']} declares {path} as an output; the file is absent at the "
                    f"end of the run (stage status: {status})"
                )
                (failures if out.get("enforce") == "fail" else warnings).append(msg)
                continue
            if out.get("expect") == "nonempty" and info["bytes"] == 0:
                failures.append(
                    f"{stage['id']} declares {path} as an output and reported "
                    f"{out.get('evidence') or 'content'}; the file is 0 bytes at the end of "
                    f"the run (stage status: {status})"
                )

        for inp in stage.get("inputs") or []:
            if not ran:
                continue
            checked_inputs += 1
            hard = inp.get("enforce") == "fail"
            kind = inp.get("kind")
            path = inp["path"]
            info = index.get(path)
            if kind == "order_violation":
                msg = (
                    f"{stage['id']} reads {path}, which {inp.get('producer')} writes "
                    f"later in the same run - a stage cannot read what a later stage writes"
                )
                if hard or strict_handoffs:
                    failures.append(msg)
                    handoff_failures += 1
                else:
                    warnings.append(msg)
                continue
            if kind == "phantom":
                if info is None:
                    msg = (
                        f"{stage['id']} reads {path}; no earlier stage writes it and the file "
                        f"is absent at the end of the run (stage status: {status})"
                    )
                    if hard or strict_handoffs:
                        failures.append(msg)
                        handoff_failures += 1
                    else:
                        warnings.append(msg)
                continue
            if kind == "handoff" and strict_handoffs:
                # The producer is a stage of this run. Two contradictions follow from
                # that: the run ended without the file, or it ended with an empty one
                # while this stage's own record claims it read something from it.
                if info is None:
                    if path in enforced_absent:
                        # the producer's own declaration fails this run already
                        continue
                    entry = missing_handoffs.setdefault(
                        path, {"producer": inp.get("producer"), "readers": []}
                    )
                    if stage["id"] not in entry["readers"]:
                        entry["readers"].append(stage["id"])
                    continue
                elif info["bytes"] == 0 and (inp.get("counted") or 0) > 0:
                    failures.append(
                        f"{stage['id']} reads {path} and its own record claims "
                        f"{inp.get('counted')}; the file is 0 bytes at the end of the run "
                        f"(stage status: {status})"
                    )
                    handoff_failures += 1

    for path, entry in sorted(missing_handoffs.items()):
        readers = entry["readers"]
        who = ", ".join(readers[:3])
        if len(readers) > 3:
            who += f" (+{len(readers) - 3} more)"
        failures.append(
            f"{who} read {path}, which {entry['producer']} declares as its output; the run "
            f"ended without the file, so those stages read nothing"
        )
        handoff_failures += 1

    summary = {
        "schema": SCHEMA,
        "outputs_checked": checked_outputs,
        "inputs_checked": checked_inputs,
        "strict_handoffs": bool(strict_handoffs),
        "handoff_failures": handoff_failures,
        "failures": len(failures),
        "warnings": len(warnings),
    }
    return failures, warnings, summary


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------

HAND_NOTES = {
    "s_upload_results_artifact": "uses: actions/upload-artifact - no shell, so no declared IO; its input is every path under the results root.",
    "s_checkout_repository": "uses: actions/checkout - no shell, so no declared IO.",
    "s_setup_go": "uses: actions/setup-go - no shell, so no declared IO.",
    "s_setup_python": "uses: actions/setup-python - no shell, so no declared IO.",
    "tool_cache": "uses: actions/cache - no shell, so no declared IO.",
}

# Outputs the extractor cannot see, added by hand and confirmed present in the
# reference run before they were written down here. The blind spot is the path
# idiom: these steps build the output path with an f-string or a variable chain
# (`f"{rd}/detection/x.json"`), which the extractor only follows for
# `os.path.join(rd, ...)` and `rd / "..."`. Each entry below was checked against
# the artifact of the run named in the contract; an entry that was NOT in that
# artifact would not be added, because a hand line that the run does not confirm
# is a guess with a citation stapled to it.
HAND_OUTPUTS = {
    "s_parameter_intelligence": ["detection/parameter_intelligence.json", "meta/parameters.jsonl"],
    "s_smart_403_bypass_bounded_after_access_co": [
        "detection/smart_403_summary.json",
        "detection/smart_403_findings.jsonl",
    ],
    "s_metrics_baseline": ["detection/metrics.json"],
    "s_manual_follow_up_commands_credential_sql": ["manual_followup/commands.md"],
    "s_export_agent_handoff": ["run-summary.json"],
    # The writes below are real and each one was read at its own write site before it
    # was added here; the extractor misses them because the path is built into a
    # variable and opened by name (`out = live / "x.jsonl"`, then `out.open("w")`).
    # Without them the contract says the file has no writer, so a stage that reads it
    # is reported as reading something nobody writes - which is the wrong finding, and
    # the reason the strict handoff mode could not be switched on.
    "s_javascript_analysis": ["js/endpoints.txt", "urls/js_derived_urls.txt"],  # normalize_linkfinder.py:220, merge_js_into_url_surface.py:47
    "s_vulnerable_components": ["detection/vulnerable_components.jsonl"],  # vulnerable_components.py:125
    "s_wayback_important_extensions_live_200_40": [
        "info_disclosure/wayback_important_ext_probes.jsonl"  # run_wayback_important_ext_probe.py:259
    ],
    "s_archive_sensitive_probe_early_tips_mile": [
        "info_disclosure/archive_sensitive_probes.jsonl"  # run_archive_sensitive_probe.py:293
    ],
    "s_information_disclosure_scan_git_backups": [
        "info_disclosure/derived_probes.jsonl",  # run_derived_disclosure_probes.py:444
        "info_disclosure/misconfig_content_hits.txt",  # run_derived_disclosure_probes.py:439
        "info_disclosure/soft_404.txt",  # filter_soft404.py:86
    ],
    "s_screenshots": ["screenshots/index.csv"],  # the screenshot tool's --write-csv-file
    "toolchain_check": ["meta/toolchain.json"],  # write_toolchain_state.py:47, called at workflow:309
    "s_live_host_probing_fingerprinting": ["live/live_asn.json"],  # probe_hosts writes its $2 (live_host_probing.sh:73)
    "s_priority_host_status_blocked_surface": ["live/blocked_surface.jsonl", "meta/scope_rejections.jsonl"],
    "s_port_scanning": ["subdomains/asn_ips_priority.txt"],  # asn_priority_select.py:94, called from port_scan.sh:70
}


def _cell(text: str, limit: int = 60) -> str:
    text = " ".join(str(text or "").split()).replace("|", "\\|")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def render_stage_table(contract: dict) -> str:
    gen = contract.get("generated_from") or {}
    coe = sum(1 for s in contract.get("stages") or [] if s.get("continue_on_error"))
    lines = [
        "# Zero Track — stage table",
        "",
        f"Generated by `scripts/stage_io.py emit` from `{gen.get('workflow')}` at commit "
        f"`{gen.get('commit') or 'HEAD'}` and the artifact of run `{gen.get('run_id') or 'n/a'}`.",
        "Do not edit by hand: regenerate it.",
        "",
        "Four facts per stage, read from that run rather than from the YAML's intentions:",
        "",
        "1. **Declares** — the files the stage's own shell writes (from the workflow and the",
        "   helper scripts it calls). `n nonempty` counts outputs whose content the stage",
        "   stated a positive number for, so an empty file at the end is a contradiction.",
        "2. **On disk** — what is actually in the artifact at the end of the run: `ok`, `EMPTY`,",
        "   `ABSENT`.",
        "3. **Next reader** — the first later stage that reads the output. `—` means nobody",
        "   reads it in this workflow: a dead output.",
        "4. **Phase record** — what the stage said about itself, verbatim status and detail.",
        "",
        f"{coe} of the {len(contract.get('stages') or [])} steps carry "
        "`continue-on-error: true`, so a stage that failed still shows a green tick at the "
        "job level. The phase record and this table are the only places that failure is "
        "visible.",
        "",
        "| # | Stage | Declares | On disk | Next reader | Phase record | Run verdict |",
        "|---|-------|----------|---------|-------------|--------------|-------------|",
    ]
    for stage in contract.get("stages") or []:
        outs = stage.get("outputs") or []
        nonempty = sum(1 for o in outs if o.get("expect") == "nonempty")
        absent = [o["path"] for o in outs if (o.get("last_run") or {}).get("absent")]
        empty = [
            o["path"]
            for o in outs
            if not (o.get("last_run") or {}).get("absent")
            and (o.get("last_run") or {}).get("bytes") == 0
        ]
        on_disk = "ok"
        if absent:
            on_disk = f"ABSENT ×{len(absent)}"
        if empty:
            on_disk = (on_disk + "; " if on_disk != "ok" else "") + f"EMPTY ×{len(empty)}"
        if not outs:
            on_disk = "no declared IO"
        readers = sorted({o["consumer"] for o in outs if o.get("consumer")})
        run = stage.get("run") or {}
        phase = "—"
        if stage.get("phase"):
            if run.get("status"):
                phase = f"`{stage['phase']}`: {_cell(run.get('status'), 30)}"
                if run.get("detail"):
                    phase += f" — {_cell(run['detail'], 60)}"
            elif run.get("statement"):
                phase = f"`{stage['phase']}`: statement only — {_cell(run['statement'], 50)}"
            else:
                phase = f"`{stage['phase']}`: no record"
        lines.append(
            "| {order} | {name} | {decl} | {disk} | {reader} | {phase} | {verdict} |".format(
                order=stage["order"],
                name=_cell(stage["name"], 46),
                decl=(f"{len(outs)}" + (f" ({nonempty} nonempty)" if nonempty else "")) if outs else "—",
                disk=on_disk,
                reader=_cell(", ".join(readers), 40) if readers else "—",
                phase=phase,
                verdict=_cell(run.get("conclusion") or "n/a", 12),
            )
        )
    warn = sum(
        1
        for stage in contract.get("stages") or []
        for out in stage.get("outputs") or []
        if out.get("enforce") == "warn"
    )
    if warn:
        lines += [
            "",
            f"{warn} declared outputs are unconfirmed: the reference run never produced them, so "
            "the gate warns rather than fails, and `docs/DATAFLOW_STAGES.md` lists each one as a "
            "work item with the run that would settle it.",
            "",
        ]
    lines += [
        "",
        "## How to read the On disk column",
        "",
        "- `ok` — every declared output was present at the end of the run.",
        "- `EMPTY ×n` — the file exists and is 0 bytes. If the stage stated a positive count for",
        "  it, that is a contradiction, not a quiet stage: the file had content when the stage",
        "  finished and does not have it now.",
        "- `ABSENT ×n` — the stage declares the file and it is not in the artifact at all.",
        "- `no declared IO` — the step has no shell this extractor can read (`uses:` actions).",
        "",
    ]
    return "\n".join(lines)


def render_dataflow(contract: dict) -> str:
    gen = contract.get("generated_from") or {}
    stages = contract.get("stages") or []
    produced = {}
    for stage in stages:
        for out in stage.get("outputs") or []:
            produced.setdefault(out["path"], stage["id"])
    dead = [
        (s["id"], o["path"])
        for s in stages
        for o in s.get("outputs") or []
        if not o.get("consumer")
    ]
    phantom = [(s["id"], i["path"]) for s in stages for i in s.get("inputs") or [] if i.get("kind") == "phantom"]
    unresolved = [
        (s["id"], i["path"]) for s in stages for i in s.get("inputs") or [] if i.get("kind") == "writer_unresolved"
    ]
    order_viol = [
        (s["id"], i["path"], i.get("producer"))
        for s in stages
        for i in s.get("inputs") or []
        if i.get("kind") == "order_violation"
    ]

    lines = [
        "# Zero Track — stage data flow",
        "",
        f"Generated by `scripts/stage_io.py docs` from `{gen.get('workflow')}` at commit "
        f"`{gen.get('commit') or 'HEAD'}` and the artifact of run `{gen.get('run_id') or 'n/a'}`.",
        "",
        "**What is generated and what is not.** The stage list, the declared inputs and outputs,",
        "each output's consumer, and every gap below are extracted from the workflow and the",
        "helper scripts it calls, then checked against that run's artifact. Two classes cannot be",
        "extracted and are marked `[HAND]`: a reader whose path is built through a variable chain",
        "the extractor cannot follow (recorded as `writer_unresolved` — the file exists, so a",
        "writer exists, but no stage can be named), and a step with no shell (`uses:` actions).",
        "Hand lines are named as such in the sections where they appear; everything else is",
        "regenerated.",
        "",
        "## Gaps",
        "",
        "A caveat that matters before any of these numbers is read as a defect count: the",
        "extractor follows literal paths and the `os.path.join(rd, ...)` / `rd / \"...\"` idioms.",
        "A reader built in a loop over a variable (`for src in ...; do cat \"$RD/urls/${src}.txt\"`)",
        "or an output built with an f-string is invisible, so a file can be listed as a dead",
        "output when a loop reads it on every run. Every row below is a candidate: open the",
        "writer and the reader before calling it a defect. The one class that is not a",
        "candidate is a `[HAND]` output, which was checked against the artifact by hand.",
        "",
        f"- **Dead outputs: {len(dead)}** — a stage writes a file no later stage reads. The quiet",
        "  defect: nothing fails, the file looks like work, and no finding can come from it.",
        f"- **Phantom inputs: {len(phantom)}** — a stage reads a file no stage writes and the file",
        "  was absent at the end of the run. The stage either invented its input or failed silently.",
        f"- **Order violations: {len(order_viol)}** — a stage reads a file a later stage writes.",
        f"- **Writer unresolved: {len(unresolved)}** — read, present in the artifact, no producing",
        "  stage visible to the extractor. Reported, not gated.",
        "",
    ]
    if dead:
        lines += ["### Dead outputs", "", "| Stage | File |", "|---|---|"]
        lines += [f"| {sid} | `{path}` |" for sid, path in dead]
        lines.append("")
    if phantom:
        lines += ["### Phantom inputs", "", "| Stage | File |", "|---|---|"]
        lines += [f"| {sid} | `{path}` |" for sid, path in phantom]
        lines.append("")
    if order_viol:
        lines += ["### Order violations", "", "| Stage | File | Written by |", "|---|---|---|"]
        lines += [f"| {sid} | `{path}` | {prod} |" for sid, path, prod in order_viol]
        lines.append("")

    # The unconfirmed declarations are a work list with a date on it, not a category
    # that lives forever: each one is either confirmed by the next run that reaches it,
    # or it is a path the extractor invented and the contract should lose.
    unconfirmed = []
    for stage in stages:
        for out in stage.get("outputs") or []:
            if out.get("enforce") == "warn":
                unconfirmed.append((stage["id"], "declares", out["path"]))
        for inp in stage.get("inputs") or []:
            if inp.get("enforce") == "warn" and inp.get("kind") in ("phantom", "order_violation"):
                unconfirmed.append((stage["id"], "reads", inp["path"]))
    if unconfirmed:
        lines += [
            "### Unconfirmed declarations - the work list",
            "",
            f"Recorded {contract.get('generated_at') or 'n/a'} from run `{gen.get('run_id') or 'n/a'}`. "
            "Each line below is a file a stage says it uses that this run never produced. One "
            "of two things is true and only a run settles which: the stage is starved or "
            "skipped on this target and the next run that reaches it will confirm the "
            "declaration, or the extractor invented the path and the contract should lose it. "
            "The gate warns on these instead of failing, because a gate that fails on its own "
            "uncertainty gets switched off. `tests/test_stage_io.py` fails once this list is "
            "30 days old, so it cannot become furniture.",
            "",
            "| Stage | Says | File | Confirmed by |",
            "|---|---|---|---|",
        ]
        for sid, verb, path in unconfirmed:
            lines.append(
                f"| {sid} | {verb} | `{path}` | a run in which {sid} reaches it |"
            )
        lines.append("")

    lines += [
        "## Per stage",
        "",
        "Each stage lists the files it reads (with the stage that writes each one) and the files",
        "it writes (with the first stage that reads each one). `—` in the reader column is a dead",
        "output. `seeded` means the file comes from the repository, not from a stage.",
        "",
    ]
    for stage in stages:
        hand = HAND_NOTES.get(stage["id"])
        lines.append(f"### {stage['order']}. {stage['name']}")
        lines.append("")
        meta = [f"id `{stage['id']}`"]
        if stage.get("phase"):
            meta.append(f"phase `{stage['phase']}`")
        if stage.get("continue_on_error"):
            meta.append("continue-on-error")
        run = stage.get("run") or {}
        if run.get("status"):
            meta.append(f"phase says `{run['status']}`")
        lines.append(" · ".join(meta))
        lines.append("")
        if hand:
            lines.append(f"[HAND] {hand}")
            lines.append("")
        ins = stage.get("inputs") or []
        outs = stage.get("outputs") or []
        if not ins and not outs:
            lines.append("No declared IO.")
            lines.append("")
            continue
        if ins:
            lines.append("Reads:")
            for i in ins:
                src = i.get("producer") or (
                    "seeded (repository)" if i.get("kind") == "seeded" else
                    "no writer visible [HAND: extractor blind spot]" if i.get("kind") == "writer_unresolved" else
                    "NOBODY WRITES IT"
                )
                lines.append(f"- `{i['path']}` ← {src}")
            lines.append("")
        if outs:
            lines.append("Writes:")
            for o in outs:
                info = o.get("last_run") or {}
                state = "absent" if info.get("absent") else f"{info.get('bytes', 0)} bytes"
                hand = "[HAND] " if o.get("source") == "hand" else ""
                lines.append(
                    f"- {hand}`{o['path']}` → {o.get('consumer') or 'NOBODY READS IT'} "
                    f"({state}; expect {o.get('expect')}"
                    + (f"; {o['evidence']}" if o.get("evidence") else "")
                    + ")"
                )
            lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_emit(args) -> int:
    contract = build_contract(
        Path(args.workflow),
        artifact=Path(args.artifact) if args.artifact else None,
        run_id=args.run_id,
        commit=args.commit,
        steps_json=Path(args.steps) if args.steps else None,
    )
    out = Path(args.contract)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(contract, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(contract['stages'])} stages)")
    if args.docs_dir:
        docs = Path(args.docs_dir)
        docs.mkdir(parents=True, exist_ok=True)
        (docs / "STAGE_TABLE.md").write_text(render_stage_table(contract), encoding="utf-8")
        (docs / "DATAFLOW_STAGES.md").write_text(render_dataflow(contract), encoding="utf-8")
        print(f"wrote {docs/'STAGE_TABLE.md'}")
        print(f"wrote {docs/'DATAFLOW_STAGES.md'}")
    return 0


def cmd_check(args) -> int:
    contract = json.loads(Path(args.contract).read_text(encoding="utf-8"))
    strict = bool(getattr(args, "strict_handoffs", False))
    failures, warnings, summary = check_stage_io(args.results_dir, contract, strict_handoffs=strict)
    rd = Path(args.results_dir)
    if rd.is_dir():
        (rd / "meta").mkdir(parents=True, exist_ok=True)
        (rd / "meta" / "stage_io.json").write_text(
            json.dumps({**summary, "failures": failures, "warnings": warnings}, indent=2) + "\n",
            encoding="utf-8",
        )
    for f in failures:
        print(f"::error::stage_io: {f}")
    for w in warnings:
        print(f"::warning::stage_io: {w}")
    print(
        f"stage_io: {summary['outputs_checked']} outputs and {summary['inputs_checked']} inputs "
        f"checked against {args.contract}; {summary['failures']} failure(s), "
        f"{summary['warnings']} warning(s)"
        + (f" ({summary['handoff_failures']} handoff failure(s), strict mode)" if strict else "")
    )
    return 1 if failures else 0


def cmd_docs(args) -> int:
    contract = json.loads(Path(args.contract).read_text(encoding="utf-8"))
    docs = Path(args.docs_dir)
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "STAGE_TABLE.md").write_text(render_stage_table(contract), encoding="utf-8")
    (docs / "DATAFLOW_STAGES.md").write_text(render_dataflow(contract), encoding="utf-8")
    print(f"wrote {docs/'STAGE_TABLE.md'} and {docs/'DATAFLOW_STAGES.md'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("emit", help="build the contract (and optionally the documents)")
    e.add_argument("--workflow", default=".github/workflows/zero-track-hunter.yml")
    e.add_argument("--artifact", default=None, help="a results tree from a real run (evidence only)")
    e.add_argument("--steps", default=None, help="saved actions/jobs payload for per-step conclusions")
    e.add_argument("--contract", default="docs/STAGE_IO_CONTRACT.json")
    e.add_argument("--docs-dir", default="docs")
    e.add_argument("--run-id", default=None)
    e.add_argument("--commit", default=None)
    e.set_defaults(func=cmd_emit)

    c = sub.add_parser("check", help="the gate")
    c.add_argument("--results-dir", required=True)
    c.add_argument("--contract", default="docs/STAGE_IO_CONTRACT.json")
    c.add_argument(
        "--strict-handoffs",
        action="store_true",
        help="fail on handoff edges too: a read no stage writes, a read of a later "
             "stage's output, a handoff whose producer left nothing, or a 0-byte read "
             "under a positive count",
    )
    c.set_defaults(func=cmd_check)

    d = sub.add_parser("docs", help="regenerate the two documents from a contract")
    d.add_argument("--contract", default="docs/STAGE_IO_CONTRACT.json")
    d.add_argument("--docs-dir", default="docs")
    d.set_defaults(func=cmd_docs)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
