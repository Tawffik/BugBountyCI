#!/usr/bin/env python3
"""
build_dataflow.py — Zero Track pipeline data-flow analyzer (read/write graph + gap detection).

Why this exists
---------------
The previous helper (`docs/build_manifest.py`) only listed *writes* for the
first job, required a hand-copied `current.yml` in the CWD, and could not tell
you which step *consumes* a file or whether a file is read before it is written.
That made it easy to introduce silent data-flow gaps: a step that writes a file
nobody reads, or reads a file nobody writes (a phantom input).

This tool builds an accurate producer→consumer graph from the workflow (and
optionally the referenced scripts) and reports three gap classes:

  * DEAD_OUTPUT      — written by a step, never read later and not an artifact
  * PHANTOM_INPUT     — read by a step, never written earlier and not pre-seeded
  * ORDER_VIOLATION  — first read happens before first write

Design goals
------------
- Read-only: never modifies the workflow or scripts.
- Deterministic: same inputs → same JSON/MD.
- Honest: everything is a *heuristic* labelled as such; it flags candidates for
  human review, it does not "prove" a bug. Consistent with the repo's
  LEAD ≠ CONFIRMED contract.
- Testable offline: pure functions + a `--self-check`.

Usage
-----
    python3 scripts/build_dataflow.py \
        --workflow .github/workflows/zero-track-hunter.yml \
        --json-out docs/DATAFLOW_GRAPH.json \
        --md-out   docs/DATAFLOW_REPORT.md \
        --check            # non-zero exit if any DEAD_OUTPUT/PHANTOM_INPUT found
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

try:
    import yaml
except ImportError:  # pragma: no cover - pyyaml is a declared CI dep
    yaml = None

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

# Directory components that are containers, not leaf files.
DIR_COMPONENTS = {
    "results",
    "ai_agent",
    "ai_infra",
    "cloud",
    "cors",
    "detection",
    "diff",
    "dorking",
    "files",
    "fuzzing",
    "info_disclosure",
    "js",
    "js_deep",
    "live",
    "logs",
    "manual_followup",
    "meta",
    "nuclei",
    "screenshots",
    "smart-fuzzing",
    "source_maps",
    "subdomains",
    "targeted",
    "triage",
    "urls",
    "waf_bypass",
    "meta/phases",
    "source_maps/analysis",
}

# Files produced outside the workflow run (cache restore / checkout / committed).
PRE_SEEDED_PREFIXES = (
    "results/",  # previous snapshot cache
    ".github/",
)

LOG_PREFIXES = ("logs/",)

# A single logical shell command line, after joining backslash continuations.
_WRITE_INDICATORS = (
    ">",
    ">>",
    "-o",
    "--output",
    "--out",
    "tee",
    "cp",
    "mv",
    "install",
    "touch",
    "truncate",
    "write_text",
    "json.dump",
    "csv.writer",
    'open(_.*, *"w"',
    ".write(",
)

# Shell separators that reset the "current command" context.
_SEPARATORS = (";", "&&", "||", "|")


@dataclass
class StepInfo:
    index: int
    name: str
    job: str
    reads: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    uses: str | None = None


@dataclass
class DataFlow:
    steps: list[StepInfo] = field(default_factory=list)
    dead_outputs: list[dict] = field(default_factory=list)
    phantom_inputs: list[dict] = field(default_factory=list)
    order_violations: list[dict] = field(default_factory=list)
    files_produced: int = 0
    files_consumed: int = 0
    steps_scanned: int = 0


# ---------------------------------------------------------------------------
# Core extraction
# ---------------------------------------------------------------------------

_RD_REF = re.compile(r"\$RD/([A-Za-z0-9_./\-]+)")


def _is_leaf(path: str) -> bool:
    """True for a file path (not a bare container dir)."""
    if path in DIR_COMPONENTS:
        return False
    if path.endswith("/"):
        return False
    return True


def _join_continuations(text: str) -> list[str]:
    """Join `\\`-continued lines into single logical command lines."""
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += raw
        logical.append(buf)
        buf = ""
    if buf:
        logical.append(buf)
    return logical


def _context_before(line: str, idx: int) -> str:
    """Substring of `line` from the last shell separator up to `idx`."""
    start = 0
    for sep in _SEPARATORS:
        pos = line.rfind(sep, 0, idx)
        if pos > start:
            start = pos + len(sep)
    return line[start:idx]


def _looks_like_write(prefix: str) -> bool:
    return any(ind in prefix for ind in _WRITE_INDICATORS)


# Shell loops: `for src in a b c; do ... "$RD/urls/${src}.txt" ... done`
_FOR_LOOP = re.compile(r'for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;]+);\s*do')
_VAR_TEMPLATE = re.compile(r'\$RD/([A-Za-z0-9_./\-]*)\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?([A-Za-z0-9_./\-]*)')


def expand_loops(text: str) -> list[str]:
    """Expand the simple `for VAR in v1 v2 ...; do` idiom into concrete lines.

    `for src in gau katana; do cat "$RD/urls/${src}.txt"; done` becomes two
    synthetic lines, so template paths like ``$RD/urls/${src}.txt`` are seen as
    real reads/writes instead of a single ``$RD/urls/`` container.
    """
    out: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _FOR_LOOP.search(line)
        if m:
            var = m.group(1)
            words = m.group(2).split()
            # gather the loop body until the matching `done` on its own
            body: list[str] = []
            j = i
            depth = 0
            while j < len(lines):
                depth += len(re.findall(r'\bdo\b', lines[j])) - len(re.findall(r'\bdone\b', lines[j]))
                if j > i:
                    body.append(lines[j])
                if depth <= 0 and j > i:
                    break
                j += 1
            for w in words:
                for bl in body:
                    subbed = re.sub(rf'\$\{{{var}\}}|\${var}\b', w, bl)
                    out.append(subbed)
            i = j + 1
            continue
        out.append(line)
        i += 1
    return out


def classify_line(line: str) -> tuple[set[str], set[str]]:
    """Return (reads, writes) discovered on one logical shell line.

    Heuristic: a path is a write if a write indicator appears in the same shell
    command segment before it; otherwise it is a read. `cp`/`mv` treat only the
    final `$RD` operand as the write target.
    """
    matches = list(_RD_REF.finditer(line))
    reads: set[str] = set()
    writes: set[str] = set()
    if not matches:
        return reads, writes

    last_rd_idx = matches[-1].start()
    for m in matches:
        path = m.group(1)
        if not _is_leaf(path):
            continue
        prefix = _context_before(line, m.start())
        is_write = _looks_like_write(prefix)
        # cp/mv: source is a read, only the final operand is the write.
        if is_write and (" cp " in f" {prefix} " or " mv " in f" {prefix} "):
            is_write = m.start() == last_rd_idx
        (writes if is_write else reads).add(path)
    return reads, writes


def classify_text(text: str) -> tuple[set[str], set[str]]:
    """classify_line over a block, expanding simple shell for-loops first."""
    reads: set[str] = set()
    writes: set[str] = set()
    for line in expand_loops("\n".join(_join_continuations(text))):
        r, w = classify_line(line)
        reads |= r
        writes |= w
    return reads, writes


def classify_inline_python(line: str) -> tuple[set[str], set[str]]:
    """Reads/writes from inline python embedded in a workflow run block.

    Catches the common heredoc/`python3 -c` idiom::

        with open(os.path.join(rd, "ai_agent", "injection_findings.txt"), "w") as f:

    and the ``Path`` variant. Returns leaf paths under the results root.
    """
    reads: set[str] = set()
    writes: set[str] = set()
    is_write = bool(_WRITE_CALL.search(line))
    for m in re.finditer(
        r'os\.path\.join\(\s*(?:rd|results_dir|results|root|out_dir|out|base)'
        r'((?:\s*,\s*"[A-Za-z0-9_.*\-]+")+)',
        line,
    ):
        segs = re.findall(r'"([A-Za-z0-9_.*\-]+)"', m.group(1))
        if not segs or segs[-1].startswith("*"):
            continue
        p = "/".join(segs)
        if _is_leaf(p):
            (writes if is_write else reads).add(p)
    return reads, writes


# `results_dir / "a" / "b.txt"`  (also `results`, `rd`, `root`, `out_dir`, `triage`)
_PATH_JOIN = re.compile(
    r'\b(?:results_dir|results|rd|root|out_dir|out|base|target_dir)\s*/\s*'
    r'"([A-Za-z0-9_.\-]+)"'
    r'(?:\s*/\s*"([A-Za-z0-9_.\-]+)")*'
)
# Individual quoted segments inside a join expression, to rebuild the full path.
_JOIN_SEGMENT = re.compile(r'/\s*"([A-Za-z0-9_.\-]+)"')
_WRITE_CALL = re.compile(
    r'(?:write_text|json\.dump\s*\(|csv\.writer'
    r'|open\s*\([^\n]*?,\s*["\']w["\'])'
)

# Glob consumers: `phases/*.json`, `glob(rd/"meta"/"phases"/"*.json")`, `iterdir`.
_GLOB_CONSUMER = re.compile(
    r'(?:glob|glob\.glob|listdir|iterdir|glob\.iglob)'
    r'.*?["\'](\*|[A-Za-z0-9_.\-]*)["\']\s*\)?\s*$'
)


def _flatten_join(match_text: str) -> str:
    segs = _JOIN_SEGMENT.findall(match_text)
    # The head segment is captured separately in the outer regex; rebuild from
    # all quoted segments after the variable.
    return "/".join(segs)


def _dq(line: str) -> str:
    """Normalize single-quoted string literals to double quotes so the path
    regexes only need to handle one quote style. Conservative: only rewrites
    `'x'` tokens that look like path segments (no embedded quotes)."""
    return re.sub(r"'([A-Za-z0-9_.\-/*]+)'", r'"\1"', line)


# `<var> = <rootvar> / "a" / "b"`  →  {var: "a/b"}   (local dir aliases)
_ALIAS_ASSIGN = re.compile(
    r'^\s*([a-z_][a-z0-9_]*)\s*=\s*'
    r'(?:results_dir|results|rd|root|base)\s*'
    r'((?:\s*/\s*"[A-Za-z0-9_.\-]+")+)',
    re.IGNORECASE,
)

# `<var> = os.path.join(<root>, "a", "b")`  →  {var: "a/b"}   (dir aliases)
_ALIAS_ASSIGN_JOIN = re.compile(
    r'^\s*([a-z_][a-z0-9_]*)\s*=\s*os\.path\.join\(\s*'
    r'(?:args\.|self\.)?(?:results_dir|results|rd|root|base)'
    r'((?:\s*,\s*"[A-Za-z0-9_.\-]+")+)\s*\)',
    re.IGNORECASE,
)


def _script_dir_aliases(script_text: str) -> dict[str, str]:
    """Map local variables that alias a results subdirectory, e.g.
    `out_dir = rd / "info_disclosure"` → ``{"out_dir": "info_disclosure"}``.
    """
    aliases: dict[str, str] = {}
    for line in script_text.splitlines():
        line = _dq(line)
        m = _ALIAS_ASSIGN.match(line)
        if m:
            var = m.group(1)
            prefix = _flatten_join(m.group(2))
            if prefix and _is_leaf(prefix) is False:
                aliases[var] = prefix
            continue
        m2 = _ALIAS_ASSIGN_JOIN.match(line)
        if m2:
            segs = re.findall(r'"([A-Za-z0-9_.\-]+)"', m2.group(2))
            prefix = "/".join(segs)
            if prefix and _is_leaf(prefix) is False:
                aliases[m2.group(1)] = prefix
    return aliases


def extract_from_script(script_text: str) -> tuple[set[str], set[str]]:
    """Best-effort reads/writes from a python helper script.

    Handles three conventions:
      1. `$RD/...` shell-style paths (rare in helpers)
      2. `results_dir / "dir" / "file"` Path joins (the common helper idiom)
      3. local dir aliases: `out_dir = rd / "info_disclosure"` then
         `out_dir / "file.json"`

    A path is a write when it appears on a line that builds a ``Path`` and calls
    a writer (`write_text`, `open(..., "w")`, `json.dump`, `csv.writer`); a path
    that is only read (counted / opened for read) is a read. When a variable-
    built path is used both ways we count it as both — the graph then treats it
    correctly (produced and consumed).

    Returns ``(reads, writes, glob_dirs)`` where ``glob_dirs`` are directory
    prefixes globbed for consumption (e.g. ``meta/phases``) — any produced file
    under such a dir is considered consumed.
    """
    reads: set[str] = set()
    writes: set[str] = set()
    glob_dirs: set[str] = set()
    aliases = _script_dir_aliases(script_text)
    alias_keys = "|".join(re.escape(k) for k in aliases) if aliases else r"(?!x)x"
    alias_join = re.compile(rf'\b(?:{alias_keys})\s*/\s*"([A-Za-z0-9_.\-]+)"')

    for line in expand_loops("\n".join(_join_continuations(script_text))):
        line = _dq(line)
        # $RD-style
        for m in _RD_REF.finditer(line):
            path = m.group(1)
            if not _is_leaf(path):
                continue
            prefix = _context_before(line, m.start())
            (writes if _looks_like_write(prefix) else reads).add(path)

        # Path-join style: rebuild every `var / "a" / "b"` on the line.
        # Only *true roots* (not local dir aliases like out_dir) build absolute
        # results-relative paths; aliases are handled in the next block.
        for jm in re.finditer(
            r'\b(?:results_dir|results|rd|root)\b'
            r'((?:\s*/\s*"[A-Za-z0-9_.\-]+")+)',
            line,
        ):
            path = _flatten_join(jm.group(1))
            if not _is_leaf(path):
                # A pure-directory join used with glob/iterdir is a glob consumer.
                if path and re.search(r'glob|iterdir|listdir', line):
                    glob_dirs.add(path)
                continue
            (writes if _WRITE_CALL.search(line) else reads).add(path)

        # Alias style: `out_dir / "file"` → "<alias-prefix>/file".
        for am in alias_join.finditer(line):
            var = am.group(0).split("/")[0].strip()
            prefix = aliases.get(var)
            if not prefix:
                continue
            path = f"{prefix}/{am.group(1)}"
            if not _is_leaf(path):
                continue
            (writes if _WRITE_CALL.search(line) else reads).add(path)

        # Bare glob over an aliased dir: `phases.glob("*.json")`.
        for gm in re.finditer(r'\b([a-z_][a-z0-9_]*)\.glob\s*\(\s*"[^"]*"', line):
            prefix = aliases.get(gm.group(1))
            if prefix:
                glob_dirs.add(prefix)

        # os.path.join(rd, "meta", "phases", "*.json") — glob or direct path.
        # Root var may be `args.results_dir` / `self.results_dir` / `results_dir`.
        for om in re.finditer(
            r'os\.path\.join\(\s*(?:args\.|self\.)?'
            r'(?:results_dir|results|rd|root|out_dir|out|base|target_dir)'
            r'((?:\s*,\s*"[A-Za-z0-9_.*\-]+")+)',
            line,
        ):
            segs = re.findall(r'"([A-Za-z0-9_.*\-]+)"', om.group(1))
            if not segs:
                continue
            if segs[-1].startswith("*"):
                glob_dirs.add("/".join(segs[:-1]))
            else:
                p = "/".join(segs)
                if _is_leaf(p):
                    (writes if _WRITE_CALL.search(line) else reads).add(p)

        # os.path.join(<alias>, "file") where <alias> is a known dir alias.
        for om in re.finditer(r'os\.path\.join\(\s*([a-z_][a-z0-9_]*)\s*,\s*"([A-Za-z0-9_.\-]+)"', line):
            prefix = aliases.get(om.group(1))
            if prefix:
                p = f"{prefix}/{om.group(2)}"
                if _is_leaf(p):
                    (writes if _WRITE_CALL.search(line) else reads).add(p)

    return reads, writes, glob_dirs


# A script reference in a run block: `scripts/foo.py` or `pipeline/x/y.py`.
_SCRIPT_REF = re.compile(
    r'\b((?:scripts|pipeline)/[A-Za-z0-9_./\-]+\.(?:py|sh))\b'
)


def _harvest_scripts(run_text: str, root: Path, cache: dict[str, tuple[set[str], set[str], set[str]]]) -> tuple[set[str], set[str], set[str]]:
    """Reads/writes/glob-dirs contributed by helper scripts referenced in a run block."""
    reads: set[str] = set()
    writes: set[str] = set()
    glob_dirs: set[str] = set()
    for ref in set(_SCRIPT_REF.findall(run_text)):
        if ref not in cache:
            path = root / ref
            if path.exists():
                cache[ref] = extract_from_script(path.read_text(encoding="utf-8", errors="replace"))
            else:
                cache[ref] = (set(), set(), set())
        r, w, g = cache[ref]
        reads |= r
        writes |= w
        glob_dirs |= g
    return reads, writes, glob_dirs


_FILE_LITERAL = re.compile(r'"([A-Za-z0-9_.\-]+\.(?:txt|json|jsonl|csv|md|sarif|log|dot|html|yaml|yml))"')


def _global_produced_basenames(root: Path) -> set[str]:
    """Basenames of every file any script in the repo writes.

    Many helpers build output paths dynamically, so a workflow-level scan alone
    cannot see them. Two heuristics combine here:

      1. Concrete write targets the extractor resolved (``write_text`` etc.).
      2. Any filename-shaped string literal passed to ``os.path.join(...)`` in a
         script that contains a writer call — catches the very common
         ``out = os.path.join(root, "detection", "hunter_queue.md")`` idiom
         where the variable chain defeats single-line resolution.

    The union is used only to suppress phantom-input false positives; a genuinely
    unwritten input has no such literal anywhere and still surfaces.
    """
    names: set[str] = set()
    for sub in ("scripts", "pipeline"):
        base = root / sub
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            _, writes, _ = extract_from_script(text)
            for w in writes:
                names.add(Path(w).name)
            if _WRITE_CALL.search(text):
                for m in re.finditer(r'os\.path\.join\(([^\n]*)\)', text):
                    for lit in _FILE_LITERAL.findall(m.group(1)):
                        names.add(lit)
    return names


def scan_workflow(workflow_path: Path, root: Path | None = None) -> DataFlow:
    if yaml is None:  # pragma: no cover
        raise RuntimeError("PyYAML is required: pip install pyyaml")
    if root is None:
        root = workflow_path.resolve().parents[2]  # repo root from .github/workflows/x.yml
    doc = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = doc.get("jobs", {}) or {}
    flow = DataFlow()
    idx = 0
    first_write: dict[str, int] = {}
    first_read: dict[str, int] = {}
    script_cache: dict[str, tuple[set[str], set[str], set[str]]] = {}
    glob_dirs: set[str] = set()

    for job_name, job in jobs.items():
        for step in job.get("steps", []) or []:
            info = StepInfo(
                index=idx,
                name=(step.get("name") or f"{job_name}:step{idx}").strip(),
                job=job_name,
                uses=step.get("uses"),
            )
            run = step.get("run") or ""
            if run:
                for line in expand_loops("\n".join(_join_continuations(run))):
                    reads, writes = classify_line(line)
                    info.reads.extend(sorted(reads))
                    info.writes.extend(sorted(writes))
                    ireads, iwrites = classify_inline_python(line)
                    info.reads.extend(sorted(ireads))
                    info.writes.extend(sorted(iwrites))
                # Attribute helper-script I/O to this step.
                sreads, swrites, sglobs = _harvest_scripts(run, root, script_cache)
                info.reads.extend(sorted(sreads))
                info.writes.extend(sorted(swrites))
                glob_dirs |= sglobs
            info.reads = sorted(set(info.reads))
            info.writes = sorted(set(info.writes))
            for w in info.writes:
                first_write.setdefault(w, idx)
            for r in info.reads:
                first_read.setdefault(r, idx)
            flow.steps.append(info)
            if run or info.uses:
                flow.steps_scanned += 1
            idx += 1

    # ---- gap detection -------------------------------------------------
    produced: set[str] = set(first_write)
    consumed: set[str] = set(first_read)
    flow.files_produced = len(produced)
    flow.files_consumed = len(consumed)

    # Basename index: a produced file satisfies a read of the same basename
    # even when the two sides were resolved under different roots (the common
    # cause of false positives when helper scripts build paths dynamically).
    produced_basenames: dict[str, str] = {}
    for p in produced:
        produced_basenames.setdefault(Path(p).name, p)
    # Plus every basename any repo script writes (dynamic paths the workflow
    # scan cannot see). Used only to suppress phantom-input false positives.
    produced_basenames_all = set(produced_basenames) | _global_produced_basenames(root)
    consumed_basenames: set[str] = {Path(p).name for p in consumed}

    def _consumed_by_glob(path: str) -> bool:
        return any(path == g or path.startswith(g + "/") for g in glob_dirs)

    for path, widx in sorted(first_write.items()):
        if path.startswith(LOG_PREFIXES) or path in DIR_COMPONENTS:
            continue
        name = Path(path).name
        if path in consumed or _consumed_by_glob(path):
            continue
        if name in consumed_basenames:
            # Same artifact read under another path form — not a real dead-end.
            continue
        flow.dead_outputs.append(
            {"file": path, "written_by": flow.steps[widx].name}
        )

    for path, ridx in sorted(first_read.items()):
        if path.startswith(LOG_PREFIXES) or path in DIR_COMPONENTS:
            continue
        if path in produced:
            if ridx < first_write.get(path, ridx):
                flow.order_violations.append(
                    {
                        "file": path,
                        "first_read_step": flow.steps[ridx].name,
                        "first_write_step": flow.steps[first_write[path]].name,
                    }
                )
            continue
        if Path(path).name in produced_basenames_all:
            # Produced somewhere under a differently-resolved path.
            continue
        flow.phantom_inputs.append(
            {"file": path, "read_by": flow.steps[ridx].name}
        )

    return flow


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def to_json(flow: DataFlow) -> dict:
    return {
        "schema": "bugbountyci.dataflow_graph.v1",
        "summary": {
            "steps_scanned": flow.steps_scanned,
            "files_produced": flow.files_produced,
            "files_consumed": flow.files_consumed,
            "dead_outputs": len(flow.dead_outputs),
            "phantom_inputs": len(flow.phantom_inputs),
            "order_violations": len(flow.order_violations),
        },
        "dead_outputs": flow.dead_outputs,
        "phantom_inputs": flow.phantom_inputs,
        "order_violations": flow.order_violations,
        "steps": [asdict(s) for s in flow.steps],
    }


def to_markdown(flow: DataFlow) -> str:
    s = to_json(flow)["summary"]
    lines = [
        "# Zero Track — Data Flow Report",
        "",
        "Auto-generated by `scripts/build_dataflow.py`. Read/write graph + gap detection.",
        "Heuristic (shell redirect / tool-output attribution) — flags candidates for review,",
        "**never auto-CONFIRMED**.",
        "",
        "**Every count below is a count of candidates, not of defects.** A candidate becomes a",
        "defect only when a person opens the reader and the writer and finds one of them missing.",
        "Two idioms are known to produce false candidates here (see Known blind spots): on",
        "2026-12-11 this report called `triage/leads.jsonl` a phantom input, and",
        "`scripts/run_triage_prioritization.py` writes it in `build()`. This report names the",
        "function, not a line: a line number is true for one commit and wrong the next.",
        "",
        "## Summary",
        "",
        f"- Steps scanned: **{s['steps_scanned']}**",
        f"- Files produced: **{s['files_produced']}**",
        f"- Files consumed: **{s['files_consumed']}**",
        f"- Dead outputs (written, no reader found): **{s['dead_outputs']}** candidates",
        f"- Phantom inputs (read, no writer found): **{s['phantom_inputs']}** candidates",
        f"- Order violations (read before write): **{s['order_violations']}** candidates",
        "",
        "## Known blind spots",
        "",
        "These make a real writer or reader invisible to the extractor, so they show up as a",
        "candidate on the wrong side. Check for them before reporting a candidate as a defect.",
        "",
        "- `path.open(\"w\")` - the extractor matches `open(..., \"w\")` but not the method form.",
        "  Since 2026-12-16 `build()` in `scripts/run_triage_prioritization.py` writes",
        "  `triage/leads.jsonl` with `.write_text(...)` on a joined path, so the extractor misses",
        "  it for that reason as well as this one.",
        "- A directory bound to a variable and joined later (`triage_dir = rd / \"triage\"`, then",
        "  `triage_dir / \"leads.jsonl\"`) loses the directory in the resolved path.",
        "",
    ]
    if flow.dead_outputs:
        lines += ["## Dead outputs (candidates)", ""]
        for d in flow.dead_outputs:
            lines.append(f"- `{d['file']}` — written by _{d['written_by']}_")
        lines.append("")
    if flow.phantom_inputs:
        lines += ["## Phantom inputs (candidates)", ""]
        for d in flow.phantom_inputs:
            lines.append(f"- `{d['file']}` — read by _{d['read_by']}_")
        lines.append("")
    if flow.order_violations:
        lines += ["## Order violations (candidates)", ""]
        for d in flow.order_violations:
            lines.append(
                f"- `{d['file']}` — read at _{d['first_read_step']}_, "
                f"first write _{d['first_write_step']}_"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def to_dot(flow: DataFlow, max_edges: int = 400) -> str:
    """Minimal Graphviz export for the producer→consumer graph."""
    edges: list[tuple[str, str]] = []
    produced: dict[str, str] = {}
    for s in flow.steps:
        for w in s.writes:
            produced.setdefault(w, s.name)
    for s in flow.steps:
        for r in s.reads:
            if r in produced:
                edges.append((produced[r], s.name))
    out = ["digraph dataflow {", '  rankdir="LR";', '  node [shape=box,fontsize=10];']
    seen: set[str] = set()
    for a, b in edges[:max_edges]:
        for n in (a, b):
            if n not in seen:
                out.append(f'  "{n}";')
                seen.add(n)
        out.append(f'  "{a}" -> "{b}";')
    out.append("}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _self_check() -> int:
    """Tiny sanity check usable from CI to prove the classifier works."""
    r, w = classify_line('subfinder -d x -o "$RD/subdomains/subfinder.txt" 2>>"$RD/logs/s.log"')
    assert "subdomains/subfinder.txt" in w, w
    assert "logs/s.log" in w, w
    r2, w2 = classify_line('cat "$RD/live/live.txt" | httpx > "$RD/live/verified.txt"')
    assert "live/live.txt" in r2, r2
    assert "live/verified.txt" in w2, w2
    r3, w3 = classify_line('cp "$RD/a.txt" "$RD/b.txt"')
    assert "a.txt" in r3 and "b.txt" in w3, (r3, w3)

    # Script extraction: Path-join write, alias write, and glob consumer.
    script = (
        "out_dir = rd / 'info_disclosure'\n"
        "(out_dir / 'summary.json').write_text('{}')\n"
        "(rd / 'triage' / 'GATE_0.md').write_text('x')\n"
        "for pj in sorted(phases.glob('*.json')):\n"
        "    pass\n"
        "phases = rd / 'meta' / 'phases'\n"
    )
    sr, sw, sg = extract_from_script(script)
    assert "triage/GATE_0.md" in sw, sw
    assert "info_disclosure/summary.json" in sw, sw
    assert "meta/phases" in sg, sg

    # os.path.join glob consumer.
    script2 = (
        "for pf in glob.glob(os.path.join(rd, 'meta', 'phases', '*.json')):\n"
        "    pass\n"
    )
    _, _, sg2 = extract_from_script(script2)
    assert "meta/phases" in sg2, sg2
    print("self-check: OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero Track data-flow analyzer")
    ap.add_argument("--workflow", default=".github/workflows/zero-track-hunter.yml")
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--md-out", default=None)
    ap.add_argument("--dot-out", default=None)
    ap.add_argument("--check", action="store_true",
                    help="exit non-zero if any gaps are found")
    ap.add_argument("--self-check", action="store_true")
    args = ap.parse_args(argv)

    if args.self_check:
        return _self_check()

    wf = Path(args.workflow)
    if not wf.exists():
        print(f"workflow not found: {wf}", file=sys.stderr)
        return 2

    flow = scan_workflow(wf)
    report = to_json(flow)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.json_out}")
    if args.md_out:
        Path(args.md_out).write_text(to_markdown(flow), encoding="utf-8")
        print(f"wrote {args.md_out}")
    if args.dot_out:
        Path(args.dot_out).write_text(to_dot(flow), encoding="utf-8")
        print(f"wrote {args.dot_out}")

    s = report["summary"]
    print(
        "dataflow: steps={steps_scanned} produced={files_produced} consumed={files_consumed} "
        "dead={dead_outputs} phantom={phantom_inputs} order={order_violations}".format(**s)
    )

    if args.check and (s["dead_outputs"] or s["phantom_inputs"] or s["order_violations"]):
        print("dataflow: gaps found (review DATAFLOW_REPORT.md)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
