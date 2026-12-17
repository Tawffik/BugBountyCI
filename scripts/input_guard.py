#!/usr/bin/env python3
"""One guard for every stage that reads a collected list.

THE DEFECT THIS EXISTS FOR

Run 49539146847: `urls/all.txt` held 661 URLs when URL collection counted it and 0
bytes when the report read it. Every stage downstream read the emptied file, ran
zero iterations, and printed its own clean zero - JS files 0, LinkFinder 0,
SecretFinder 0, Cariddi 0, TruffleHog 0, Mantra 0. Each stage did exactly what it
was told. A reader sees six zeros and concludes the target has no JavaScript, no
secrets and no endpoints. The truth is that nothing was looked at.

The stages could not tell the difference because the only thing they checked was
`[ -s "$RD/..." ]`, which answers "is this file non-empty right now" and says
nothing about whether the input was ever there, or whether it was emptied after
the producer counted it. And the number they printed was `wc -l` of their own
output, which is 0 for "ran over nothing" and 0 for "ran over 40 files and found
nothing" alike.

THE RULE

No stage may consume an input that is absent or empty and report a result. It
stops, and says `not_run` with the missing input named, the count the producer
recorded, and the count it found. Where a stage legitimately finds nothing over a
non-empty input, that is `empty` - a real result - and it is reported as a count
*of its input*, never as a bare 0.

ONE IMPLEMENTATION

This module is the implementation. `input_guard`/`stage_result` in
pipeline_lib.sh are two-line call sites over it, and STAGE_REGISTRY below is the
single list of consuming stages that both the workflow and the health report read.
A stage that prints a finding count without a ledger row for its input shows up in
the anchor check as `unanchored`, which is the state this file exists to make
visible.

WHAT IT DOES NOT DO

It never retries to manufacture a non-zero, and it never re-derives a missing
input from somewhere else. If the input is missing, the honest output is that it
is missing.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "bugbountyci.stage_inputs.v1"
ANCHOR_SCHEMA = "bugbountyci.anchor_check.v1"
LEDGER_REL = "meta/stage_inputs.jsonl"
ANCHOR_REL = "meta/anchor_check.json"

# Exit code for "this stage must not run". 3 matches the convention already used by
# scripts/vulnerable_components.py: nothing was checked is not a zero.
EXIT_NOT_RUN = 3

# Every stage that consumes a collected list, in the order the pipeline runs them.
# `label` is the row name in the health report - the anchor check joins on it, so a
# report row that is not in this table is a row nobody anchored.
STAGE_REGISTRY = [
    {
        "stage": "js_analysis",
        "label": "JS files analyzed (round 1, crawled)",
        "phase": "javascript_analysis",
        "input": "urls/all.txt",
        "unit": "URLs",
        "output": "js/files.txt",
    },
    {
        "stage": "js_analysis/idor",
        "label": "IDOR candidates (numeric-id URLs)",
        "phase": "javascript_analysis",
        "input": "urls/all.txt",
        "unit": "URLs",
        "output": "js/idor_candidates.txt",
    },
    {
        "stage": "js_deep/linkfinder",
        "label": "LinkFinder endpoints (from JS bodies)",
        "phase": "js_deep",
        "input": "js/bodies",
        "unit": "JS bodies",
        "output": "js_deep/linkfinder_endpoints.txt",
    },
    {
        "stage": "js_deep/secretfinder",
        "label": "SecretFinder secrets (from JS bodies)",
        "phase": "js_deep",
        "input": "js/bodies",
        "unit": "JS bodies",
        "output": "js_deep/secretfinder_secrets.txt",
    },
    {
        "stage": "js_deep/cariddi",
        "label": "Cariddi findings (endpoints/secrets/extensions)",
        "phase": "js_deep",
        "input": "live/hostname_targets.txt",
        "unit": "live hosts",
        "output": "js_deep/cariddi_findings.txt",
    },
    {
        "stage": "js_deep/trufflehog",
        "label": "TruffleHog findings (JS bodies)",
        "phase": "js_deep",
        "input": "js/bodies",
        "unit": "JS bodies",
        "output": "js_deep/trufflehog_findings.jsonl",
    },
    {
        "stage": "js_deep/gitleaks",
        "label": "Gitleaks findings (JS bodies)",
        "phase": "js_deep",
        "input": "js/bodies",
        "unit": "JS bodies",
        "output": "js_deep/gitleaks_findings.json",
    },
    {
        "stage": "js_deep/mantra",
        "label": "Mantra API-key findings (JS/HTML)",
        "phase": "js_deep",
        "input": "js/files.txt",
        "unit": "JS URLs",
        "output": "js_deep/mantra_findings.txt",
    },
    {
        "stage": "source_maps",
        "label": "Source maps found (from JS URLs)",
        "phase": "source_maps",
        "input": "js/files.txt",
        "unit": "JS URLs",
        "output": "source_maps/analysis/found.txt",
    },
    {
        "stage": "early_scanners/subzy",
        "label": "Subzy takeover findings (2nd opinion)",
        "phase": "early_scanners",
        "input": "subdomains/all_subs.txt",
        "unit": "subdomains",
        "output": "targeted/subzy_takeover.txt",
    },
    {
        "stage": "early_scanners/arjun",
        "label": "Arjun hidden parameters",
        "phase": "early_scanners",
        "input": "live/hostname_targets.txt",
        "unit": "hosts",
        "output": "targeted/arjun_params.txt",
    },
    {
        "stage": "late_scanners/dalfox",
        "label": "Dalfox XSS findings",
        "phase": "late_scanners",
        "input": "feed/dalfox_urls.txt",
        "unit": "feed URLs",
        "output": "targeted/dalfox_xss.txt",
    },
    {
        "stage": "late_scanners/corsy",
        "label": "Corsy CORS findings",
        "phase": "late_scanners",
        "input": "feed/corsy_urls.txt",
        "unit": "feed URLs",
        "output": "targeted/corsy_findings.txt",
    },
    {
        "stage": "late_scanners/crlfuzz",
        "label": "CRLFuzz findings",
        "phase": "late_scanners",
        "input": "feed/crlf_urls.txt",
        "unit": "feed URLs",
        "output": "targeted/crlfuzz_findings.txt",
    },
]

_BY_STAGE = {e["stage"]: e for e in STAGE_REGISTRY}

# A producer records its own output count under a name its phase detail already uses.
# These aliases let the guard find "urls=661" in the url_collection phase record
# without every producer having to learn a new vocabulary.
_ALIASES = {
    "urls/all.txt": ("urls", "all"),
    "js/files.txt": ("files", "js"),
    "js/bodies": ("bodies", "js_bodies"),
    "live/live.txt": ("live", "live_hosts"),
    "live/hostname_targets.txt": ("hosts", "targets", "hostname_targets"),
    "subdomains/all_subs.txt": ("subs", "all_subs"),
    "subdomains/resolved.txt": ("resolved",),
}

_DETAIL_KV = re.compile(r"([A-Za-z_][A-Za-z0-9_./-]*)=(\d+)")


# --------------------------------------------------------------------------- io


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def count_input(path) -> tuple[int, str]:
    path = Path(path)
    """Count what a stage actually consumes.

    Returns (count, kind) where kind is file, dir or absent. A file counts
    non-blank lines; a directory counts regular files beneath it, because that is
    what a scanner pointed at a directory iterates over.
    """
    try:
        if path.is_dir():
            return (sum(1 for p in path.rglob("*") if p.is_file()), "dir")
        if path.is_file():
            n = 0
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.strip():
                        n += 1
            return (n, "file")
    except OSError:
        return (0, "absent")
    return (0, "absent")


def count_output(path) -> int:
    """Count findings in a stage's output, whatever shape the tool writes.

    A JSON list (gitleaks) holds its findings inside one line, so counting lines
    would report 1 for an empty report and 1 for fifty findings alike.
    """
    path = Path(path)
    if not path.is_file():
        return 0
    if path.suffix == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "null")
        except (OSError, json.JSONDecodeError):
            data = None
        if isinstance(data, list):
            return len(data)
        if isinstance(data, dict):
            for key in ("findings", "results", "issues", "data"):
                if isinstance(data.get(key), list):
                    return len(data[key])
            return 1 if data else 0
    n = 0
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    n += 1
    except OSError:
        return 0
    return n


def read_ledger(rd: Path) -> list[dict]:
    path = rd / LEDGER_REL
    rows: list[dict] = []
    if not path.is_file():
        return rows
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return rows


def append_ledger(rd: Path, row: dict) -> None:
    path = rd / LEDGER_REL
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    except OSError as exc:  # a ledger that cannot be written must say so, not vanish
        print(f"⚠️ input_guard: could not write {path}: {exc}", file=sys.stderr)


# ------------------------------------------------------------------- producer


def producer_count(rd: Path, relpath: str) -> tuple[int, str] | None:
    """The highest count anyone ever recorded for this path.

    That is the "at collection" number. Sources, in order: an explicit record in
    the ledger (a producer that called `record`), then any phase detail of the
    form `key=N` where the key names this path. The maximum is used rather than
    the latest, because the point is what the file held when its producer
    finished with it - a later stage reporting the same path as 0 is the symptom,
    not the history.
    """
    best: tuple[int, str] | None = None

    for row in read_ledger(rd):
        if row.get("kind") != "record" or row.get("path") != relpath:
            continue
        try:
            n = int(row.get("count") or 0)
        except (TypeError, ValueError):
            continue
        if n > 0 and (best is None or n > best[0]):
            best = (n, f"recorded by {row.get('stage') or 'a stage'}")

    keys = set(_ALIASES.get(relpath, ())) | {Path(relpath).stem, Path(relpath).name}
    phase_dir = rd / "meta" / "phases"
    if phase_dir.is_dir():
        for pf in sorted(phase_dir.glob("*.json")):
            try:
                detail = str(json.loads(pf.read_text(encoding="utf-8", errors="replace")).get("detail", ""))
            except (OSError, json.JSONDecodeError):
                continue
            for m in _DETAIL_KV.finditer(detail):
                if m.group(1) not in keys:
                    continue
                n = int(m.group(2))
                if n > 0 and (best is None or n > best[0]):
                    best = (n, f"phase {pf.stem} detail {m.group(1)}={n}")
    return best


def _not_run_message(relpath: str, status: str, producer: tuple[int, str] | None,
                     blocked_by: str = "") -> str:
    """Say which of the two absences this is, because only one of them is about the target.

    2026-12-17, runs 50052180422 and 50052612582: both died at scope provisioning, and the run then reported
    `no_input: live/live.txt, 0 row(s) (absent) - nothing to do here, and that is a fact about the target`. The state
    was right and the sentence was false: live/live.txt was absent because the step that produces it never ran, not
    because the target has nothing. A producer that ran and recorded zero is a result; a producer that never ran is
    the absence of one, and a reader who cannot tell them apart will read the second as the first.
    """
    now = "0 now" if status == "empty" else "absent now"
    what = "empty" if status == "empty" else "missing"
    if producer:
        return (f"not_run: input {relpath} is {what} (the producer counted {producer[0]} at collection, {now}) - "
                f"the producer ran, so the zero is a fact about the target")
    stopped = f" - {blocked_by} never produced it" if blocked_by else ""
    return (f"not_run: input {relpath} is {what} and no producer ever counted it{stopped}. This says nothing "
            f"about the target: the run never collected it")


# ------------------------------------------------------------------ commands


def _rel(rd: Path, p: str) -> str:
    """Record inputs relative to the results dir, so a row means the same thing
    whether the call site passed `$RD/js/bodies` or `results/<ts>/js/bodies`."""
    rds = str(rd).rstrip("/")
    ps = str(p)
    if ps == rds:
        return "."
    if ps.startswith(rds + "/"):
        return ps[len(rds) + 1:]
    try:
        path = Path(ps)
        if path.is_absolute():
            return str(path.resolve().relative_to(Path(rds).resolve()))
    except (ValueError, OSError):
        return p
    return p


def check(
    rd: Path,
    stage: str,
    inputs: list[str],
    output: str | None = None,
    phase: str | None = None,
    unit: str | None = None,
    minimum: int = 1,
) -> dict:
    """The shared guard: is this stage allowed to run at all?"""
    entry = _BY_STAGE.get(stage, {})
    output = _rel(rd, output) if output else entry.get("output")
    phase = phase or entry.get("phase")
    unit = unit or entry.get("unit") or "items"
    inputs = [_rel(rd, i) for i in inputs]

    verdict = "ok"
    detail_input = inputs[0] if inputs else ""
    counts: list[dict] = []
    for rel in inputs:
        n, kind = count_input(rd / rel)
        counts.append({"input": rel, "count": n, "kind": kind})
        if kind == "absent":
            verdict = "missing" if verdict == "ok" else verdict
            if verdict == "missing":
                detail_input = rel
        elif n < minimum:
            if verdict != "missing":
                verdict = "empty"
                detail_input = rel

    producer = producer_count(rd, detail_input) if detail_input else None
    message = ""
    if verdict != "ok":
        # Name the step that stopped it, when the ledger knows one that failed before this stage ran.
        blocked_by = ""
        for prior in read_ledger(rd):
            if prior.get("kind") == "result" and prior.get("status") in ("not_run", "error"):
                blocked_by = str(prior.get("stage") or "")
                break
        message = _not_run_message(detail_input, verdict, producer, blocked_by)

    row = {
        "schema": SCHEMA,
        "kind": "check",
        "ts": _now(),
        "stage": stage,
        "phase": phase,
        "inputs": counts,
        "input": detail_input,
        "status": verdict,
        "producer": {"count": producer[0], "source": producer[1]} if producer else None,
        "output": output,
        "unit": unit,
        "message": message,
    }
    append_ledger(rd, row)
    return row


def cmd_check(args: argparse.Namespace) -> int:
    rd = Path(args.results_dir)
    row = check(rd, args.stage, args.input, args.output, args.phase, args.unit, args.min)
    if row["status"] == "ok":
        n = row["inputs"][0]["count"]
        print(f"input ok: {row['input']} = {n} {row['unit']}")
        return 0
    print(f"⚪ {args.stage}: {row['message']}")
    return EXIT_NOT_RUN


def cmd_record(args: argparse.Namespace) -> int:
    rd = Path(args.results_dir)
    rel = _rel(rd, args.path)
    n, kind = count_input(rd / rel)
    append_ledger(
        rd,
        {
            "schema": SCHEMA,
            "kind": "record",
            "ts": _now(),
            "stage": args.stage,
            "path": rel,
            "count": n,
            "input_kind": kind,
        },
    )
    print(f"recorded: {rel} = {n}")
    return 0


def cmd_not_configured(args: argparse.Namespace) -> int:
    """A stage that did not run, by policy, records that instead of leaving a zero to be read as a result.

    On run 49703413629 subzy was skipped because it cannot send the programme's user agent. The step said so in the log,
    and the health report still printed "Subzy takeover findings: empty (0 of 131 subdomains) - a real result", because
    the anchor reads the input check, which found a healthy input and an empty artefact. An empty artefact from a stage
    that never ran is the exact confusion this whole document is about, so the stage now writes the row that says so.
    """
    rd = Path(args.results_dir)
    entry = _BY_STAGE.get(args.stage, {})
    rel = args.input or entry.get("input") or ""
    n, kind = count_input(rd / rel) if rel else (0, "absent")
    row = {
        "schema": SCHEMA,
        "kind": "check",
        "ts": _now(),
        "stage": args.stage,
        "phase": entry.get("phase"),
        "inputs": [{"input": rel, "count": n, "kind": kind}] if rel else [],
        "input": rel,
        "status": "not_configured",
        "producer": None,
        "output": entry.get("output"),
        "unit": entry.get("unit") or "items",
        "message": args.message,
    }
    append_ledger(rd, row)
    print(f"⚪ {args.stage}: {args.message}")
    return 0


# What a tool says when it declined to test the input at all. A tool that refuses its feed and
# a tool that tested it and found nothing write the same empty file; only the tool's own words
# tell them apart. Measured on run 49736963090: corsy printed " - No valid URLs to test." over a
# 23-URL feed and the stage was recorded "empty - a real result over a non-empty input".
REFUSAL_PATTERNS = (
    "no valid url", "no valid urls", "nothing to test", "no urls to test", "no targets",
    "no target to", "0 urls", "no input", "invalid input", "could not read",
)


def refusal_sentence(tool_output: str) -> str:
    """The tool's own sentence saying it tested nothing, or "" when it said nothing like that."""
    for line in (tool_output or "").splitlines():
        low = line.strip().lower()
        if not low:
            continue
        if any(pat in low for pat in REFUSAL_PATTERNS):
            return line.strip()
    return ""


def cmd_result(args: argparse.Namespace) -> int:
    """Print a stage's result anchored to the input it ran over.

    This is what replaces `echo "✅ X: $(wc -l < out)"`. The number printed here
    cannot be a bare zero: either the input was empty and the stage says not_run,
    or the input had N items and the zero is printed as "0 of N".
    """
    rd = Path(args.results_dir)
    entry = _BY_STAGE.get(args.stage, {})
    output = _rel(rd, args.output) if args.output else entry.get("output")
    checks = [r for r in read_ledger(rd) if r.get("kind") == "check" and r.get("stage") == args.stage]
    row = checks[-1] if checks else None
    out_n = count_output(rd / output) if output else 0

    if row is None:
        # A stage that never called the guard is unanchored - say so rather than
        # print a count that carries no input.
        print(f"⚪ {args.stage}: unanchored - no input record; {out_n} finding(s) cannot be read")
        return 0

    unit = row.get("unit") or entry.get("unit") or "items"
    in_n = int((row.get("inputs") or [{}])[0].get("count") or 0)
    # Four states, not two. `error` and `refused` exist because an empty file cannot tell you
    # which of them happened, and calling either one "empty" asserts a fact about the target that
    # the run never established.
    said = refusal_sentence(getattr(args, "tool_said", "") or "")
    tool_exit = getattr(args, "tool_exit", None)
    cut_short = (getattr(args, "cut_short", None) or "").strip()
    if row.get("status") != "ok":
        status = "not_run"
    elif cut_short:
        # A fifth state (2026-12-17): the runner stopped the tool at its wall-clock budget, so the tool
        # covered part of the input. It is not `empty` (which is a measurement over the whole input) and
        # not `error` (the tool did not break - `timeout` returns 124 for a kill, which is not a crash).
        status = "cut_short"
    elif tool_exit is not None and tool_exit != 0:
        status = "error"
    elif said:
        status = "refused"
    elif out_n == 0:
        status = "empty"
    else:
        status = "findings"
    if status == "not_run":
        print(f"⚪ {args.stage}: {row.get('message')}")
    elif status == "cut_short":
        print(f"⏳ {args.stage}: {cut_short} - {out_n} finding(s) so far is not a result over the whole feed")
    elif status == "error":
        print(f"❌ {args.stage}: the tool exited {tool_exit} over {in_n} {unit} - {out_n} finding(s) "
              f"is not a result; the run cannot say whether the input was tested")
    elif status == "refused":
        print(f"⛔ {args.stage}: the tool refused its input and said so: \"{said}\" - 0 of {in_n} {unit} were tested")
    elif status == "empty":
        print(f"✅ {args.stage}: 0 findings over {in_n} {unit} (empty - a real result over a non-empty input)")
    else:
        print(f"✅ {args.stage}: {out_n} findings over {in_n} {unit}")

    append_ledger(
        rd,
        {
            "schema": SCHEMA,
            "kind": "result",
            "ts": _now(),
            "stage": args.stage,
            "input": row.get("input"),
            "input_count": in_n,
            "output": output,
            "output_count": out_n,
            "status": status,
            "tool_exit": tool_exit,
            "tool_said": said,
            "cut_short": cut_short or None,
        },
    )
    return 0


def anchor(rd) -> dict:
    """The general form: every count carries the count of its own input."""
    rd = Path(rd)
    ledger = read_ledger(rd)
    latest: dict[str, dict] = {}
    for row in ledger:
        if row.get("kind") == "check" and row.get("stage"):
            latest[row["stage"]] = row

    stages: dict[str, dict] = {}
    for entry in STAGE_REGISTRY:
        stage = entry["stage"]
        row = latest.get(stage)
        if row is None:
            stages[stage] = {
                "stage": stage,
                "label": entry["label"],
                "status": "unanchored",
                "input": entry["input"],
                "input_count": None,
                "input_count_now": count_input(rd / entry["input"])[0],
                "output": entry["output"],
                "output_count": count_output(rd / entry["output"]),
                "unit": entry["unit"],
                "message": (
                    f"unanchored: no record of what this stage read ({entry['input']}), "
                    f"so its count cannot be read as a result"
                ),
            }
            continue

        rel = row.get("input") or entry["input"]
        output = row.get("output") or entry["output"]
        unit = row.get("unit") or entry["unit"]
        in_at_stage = int((row.get("inputs") or [{}])[0].get("count") or 0)
        in_now = count_input(rd / rel)[0]
        out_n = count_output(rd / output)
        producer = row.get("producer") or None

        if row.get("status") != "ok":
            status = "not_run"
            message = row.get("message") or _not_run_message(rel, row.get("status") or "empty", None)
        elif in_now == 0:
            status = "input_lost_after_run"
            message = (
                f"input {rel} was {in_at_stage} when this stage ran and is 0 now; "
                f"the {out_n} finding(s) it reported cannot be re-derived"
            )
        elif out_n == 0:
            status = "empty"
            message = f"0 findings over {in_at_stage} {unit} (empty - a real result)"
        else:
            status = "findings"
            message = f"{out_n} findings over {in_at_stage} {unit}"

        stages[stage] = {
            "stage": stage,
            "label": entry["label"],
            "status": status,
            "input": rel,
            "input_count": in_at_stage,
            "input_count_now": in_now,
            "producer": producer,
            "output": output,
            "output_count": out_n,
            "unit": unit,
            "message": message,
        }

    summary = {
        "stages": len(stages),
        "not_run": sum(1 for s in stages.values() if s["status"] == "not_run"),
        "empty": sum(1 for s in stages.values() if s["status"] == "empty"),
        "findings": sum(1 for s in stages.values() if s["status"] == "findings"),
        "input_lost_after_run": sum(1 for s in stages.values() if s["status"] == "input_lost_after_run"),
        "unanchored": sum(1 for s in stages.values() if s["status"] == "unanchored"),
    }
    return {"schema": ANCHOR_SCHEMA, "generated_at": _now(), "summary": summary, "stages": stages}


def render_anchor_md(result: dict) -> str:
    s = result["summary"]
    lines = [
        "## Anchor check - every count carries its input",
        "",
        f"{s['stages']} consuming stage(s): {s['not_run']} not_run on an empty input, "
        f"{s['empty']} empty over a non-empty input, {s['findings']} with findings, "
        f"{s['input_lost_after_run']} whose input was emptied after it ran, "
        f"{s['unanchored']} unanchored.",
        "",
        "| Stage | Input | Result |",
        "|---|---|---|",
    ]
    for stage in result["stages"].values():
        lines.append(f"| {stage['label']} | `{stage['input']}` | {stage['message']} |")
    return "\n".join(lines)


def cmd_anchor(args: argparse.Namespace) -> int:
    rd = Path(args.results_dir)
    result = anchor(rd)
    out = rd / ANCHOR_REL
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"⚠️ input_guard: could not write {out}: {exc}", file=sys.stderr)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_anchor_md(result))
    if args.strict and result["summary"]["unanchored"]:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check", help="may this stage run over this input?")
    p.add_argument("--results-dir", required=True)
    p.add_argument("--stage", required=True)
    p.add_argument("--input", action="append", required=True)
    p.add_argument("--output", default=None)
    p.add_argument("--phase", default=None)
    p.add_argument("--unit", default=None)
    p.add_argument("--min", type=int, default=1)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("record", help="a producer records what it wrote")
    p.add_argument("--results-dir", required=True)
    p.add_argument("--stage", required=True)
    p.add_argument("--path", required=True)
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("not-configured", help="a stage that did not run, by policy, says so")
    p.add_argument("--results-dir", required=True)
    p.add_argument("--stage", required=True)
    p.add_argument("--input", default=None)
    p.add_argument("--message", required=True)
    p.set_defaults(func=cmd_not_configured)

    p = sub.add_parser("result", help="print a stage result anchored to its input")
    p.add_argument("--results-dir", required=True)
    p.add_argument("--stage", required=True)
    p.add_argument("--output", default=None)
    p.add_argument("--tool-exit", type=int, default=None,
                   help="the tool's own exit status; non-zero means error, never empty")
    p.add_argument("--tool-said", default="",
                   help="the tool's own output, so a refusal can be read as a refusal")
    p.add_argument("--cut-short", default=None,
                   help="the runner stopped the tool at its budget, covering part of the input: the "
                        "sentence carries both numbers and this is neither empty nor an error")
    p.set_defaults(func=cmd_result)

    p = sub.add_parser("anchor", help="the whole-run anchor check")
    p.add_argument("--results-dir", required=True)
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true")
    p.set_defaults(func=cmd_anchor)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
