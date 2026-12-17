#!/usr/bin/env python3
"""Which pipeline stages have evidence that they work, and which have only a gate.

The question this answers is not "does the stage run" but "would anything go red if the stage stopped producing
what it declares". Three kinds of answer, strongest first:

  asserted     a test names the stage, so something fails when its output is wrong
  fault-pinned a fault-injection case proves the gate reddens for this stage when its output is removed
  gate-only    the step requires its declared output to be present; nothing checks what is in it
  no-gate      nothing requires anything: a declared output, if there is one, is nobody's responsibility

A gate is a claim of presence. It is real evidence and it is not the same evidence as a test, so the two are counted
apart rather than summed into one reassuring number.

    python3 scripts/stage_evidence.py --repo . --json /tmp/stage-evidence.json
    python3 scripts/stage_evidence.py --repo . --md docs/STAGE-EVIDENCE.md
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

CONTRACT = "docs/STAGE_IO_CONTRACT.json"
WORKFLOW = ".github/workflows/zero-track-hunter.yml"
GATE_CALLS = ("phase_require_file", "phase_require_statement", "phase_require(", "phase_statement(",
              "require_tools", "write_phase_status", "write_phase_not_applicable")
SCRIPT_REF = re.compile(r"(scripts/[A-Za-z0-9_.\-/]+\.(?:sh|py))")


def _step_bodies(workflow_text: str) -> dict:
    """Map step id -> the body of that step, without a YAML parser: the contract already carries the ids."""
    out: dict = {}
    lines = workflow_text.splitlines()
    current = None
    buf: list = []
    for line in lines:
        m = re.match(r"\s*-?\s*id:\s*(\S+)\s*$", line)
        if m:
            if current:
                out[current] = "\n".join(buf)
            current = m.group(1)
            buf = []
            continue
        if current:
            buf.append(line)
    if current:
        out[current] = "\n".join(buf)
    return out


def _with_scripts(body: str, repo: Path) -> str:
    """A step that is one line calling a script keeps its gate inside the script.

    `s_pipeline_health_report` is `run: bash scripts/pipeline_health_report.sh`, and that script ends with
    `phase_require_file ... meta/pipeline_health.md`. Reading only the step body called it ungated, which is how
    the first version of this instrument got the count wrong.
    """
    text = body
    seen = set()
    for rel in SCRIPT_REF.findall(body):
        if rel in seen:
            continue
        seen.add(rel)
        try:
            text += "\n" + (repo / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return text


def _test_text(repo: Path) -> str:
    parts = []
    for p in sorted((repo / "tests").rglob("*.py")):
        parts.append(p.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def _fault_stages(repo: Path) -> dict:
    """stage id -> the fault cases that exercise it."""
    out: dict = {}
    for p in sorted((repo / "tests" / "fault_transcripts").glob("*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        sid = ((d.get("stage") or {}).get("step_id") or "").strip()
        if sid:
            out.setdefault(sid, []).append(p.stem)
    return out


def classify(repo: Path) -> dict:
    repo = Path(repo)
    contract = json.loads((repo / CONTRACT).read_text(encoding="utf-8"))
    bodies = _step_bodies((repo / WORKFLOW).read_text(encoding="utf-8", errors="replace"))
    tests = _test_text(repo)
    faults = _fault_stages(repo)
    rows = []
    for st in contract.get("stages", []):
        sid = st.get("id") or ""
        body = _with_scripts(bodies.get(sid, ""), repo)
        declared = [o.get("path", "") for o in (st.get("outputs") or []) if o.get("path")]
        enforced = [o for o in (st.get("outputs") or []) if (o.get("enforce") or "") == "fail"]
        gated = any(call in body for call in GATE_CALLS)
        named = bool(sid) and sid in tests
        faulted = faults.get(sid, [])
        if named:
            kind = "asserted"
        elif faulted:
            kind = "fault-pinned"
        elif gated:
            kind = "gate-only"
        else:
            kind = "no-gate"
        rows.append({"id": sid, "name": st.get("name", ""), "phase": st.get("phase"),
                     "kind": kind, "gated": gated, "named_in_tests": named, "fault_cases": faulted,
                     "declared_outputs": declared,
                     "enforced_outputs": [o.get("path", "") for o in enforced]})
    counts: dict = {}
    for r in rows:
        counts[r["kind"]] = counts.get(r["kind"], 0) + 1
    return {"stages": len(rows), "counts": counts, "rows": rows}


def declared_but_unnamed(repo: Path, result: dict) -> list:
    """Stages whose declared outputs appear nowhere in the step that is supposed to write them.

    This is the sharper question than "is the stage gated": a gate on some other file of the same phase reads like
    evidence and covers nothing. Run 49923903214's contract listed 8 such stages before the script references were
    followed and the gate calls widened.
    """
    repo = Path(repo)
    bodies = _step_bodies((repo / WORKFLOW).read_text(encoding="utf-8", errors="replace"))
    out = []
    for row in result["rows"]:
        outs = row["declared_outputs"]
        if not outs:
            continue
        body = _with_scripts(bodies.get(row["id"], ""), repo)
        if not any(Path(o).name in body for o in outs):
            out.append({"id": row["id"], "kind": row["kind"], "outputs": outs})
    return out


def render_md(result: dict, generated: str) -> str:
    counts = result["counts"]
    order = ["asserted", "fault-pinned", "gate-only", "no-gate"]
    lines = [f"# Stage evidence, {generated}", "",
             f"{result['stages']} stages in `{CONTRACT}`. Instrument: `scripts/stage_evidence.py`, which reads the",
             "contract for the ids and declared outputs, the workflow for the gate calls inside each step, `tests/`",
             "for a test that names the stage, and `tests/fault_transcripts/` for a fault case that pins it.", "",
             "| evidence | stages |", "| --- | --- |"]
    for k in order:
        lines.append(f"| {k} | {counts.get(k, 0)} |")
    lines += ["", "A gate is a claim that a file is present. It is not a claim that its contents are right, which is",
              "why it is counted apart from a test and never added to it.", "",
              "## Stages with no test", "",
              "| stage | evidence | gate | declared outputs |", "| --- | --- | --- | --- |"]
    for r in result["rows"]:
        if r["kind"] == "asserted":
            continue
        outs = ", ".join(f"`{p}`" for p in r["declared_outputs"][:3]) or "none"
        if len(r["declared_outputs"]) > 3:
            outs += f" (+{len(r['declared_outputs']) - 3})"
        lines.append(f"| `{r['id']}` | {r['kind']} | {'yes' if r['gated'] else 'no'} | {outs} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--json")
    ap.add_argument("--md")
    ap.add_argument("--generated", default="")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when a stage declares an output its own step never names")
    a = ap.parse_args()
    result = classify(a.repo)
    unnamed = declared_but_unnamed(a.repo, result)
    if a.json:
        Path(a.json).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if a.md:
        # A regeneration owns the table, not the prose above it. On 2026-12-17 a run of this script wrote over a
        # hand-written preamble that recorded the two wrong counts this instrument produced before it was right -
        # the most useful paragraph in the file, deleted by the tool that was supposed to maintain it. Everything
        # above the generated heading is kept.
        out = Path(a.md)
        preamble = ""
        if out.is_file():
            existing = out.read_text(encoding="utf-8")
            cut = existing.find("\n# Stage evidence")
            if cut > 0:
                preamble = existing[:cut].rstrip() + "\n\n"
            elif cut < 0 and existing.strip():
                # No generated heading in it at all: the whole file is hand-written prose, so it is all preamble.
                preamble = existing.rstrip() + "\n\n"
        out.write_text(preamble + render_md(result, a.generated or "unstated"), encoding="utf-8")
    print(f"stages={result['stages']} " + " ".join(f"{k}={v}" for k, v in sorted(result["counts"].items())))
    print(f"declared_but_unnamed={len(unnamed)}" + (" " + " ".join(u["id"] for u in unnamed) if unnamed else ""))
    if a.check and unnamed:
        print("FAIL: a declared output that no step names is a contract the harness does not keep", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
