#!/usr/bin/env python3
"""The run-state vocabulary: one word for each kind of zero.

Every stage in this pipeline can end with nothing to show. Until now all of those
endings printed the same digit, so a reader could not tell a stage that needs a key
from a stage that ran and found nothing, and the run summary could not tell a clean
run from a run whose instruments were absent.

Four states, and the rule that makes them worth having:

  not_configured  the stage needs a key, a credential, a switch or a tool that is
                  not present. The stage cannot have measured the target.
  broken          the stage ran, its input was there, and it produced nothing.
  empty           the stage ran correctly and the target has nothing here.
  absent          no output and no record at all: the stage never reported.

The rule: a row that prints a number instead of one of these is a defect in the row.
A bare `0` cannot say which of the four it is. A positive count is still printed as
a count - a stage that found 33 parameters needs no word.

The vocabulary is not new. `ai_report` and `priority_disclosure` already write
`not_configured` phase records, the funnel already prints `ABSENT` for a stage that
left no file, and the phase gate already counts `not_configured` as a failure. This
module is where those three become one list that the funnel, the step summary and
the gate all read, instead of four spellings of the same idea.

Precedence, and why it is this order:

  1. a declared requirement that is missing   -> not_configured (the variable or
     tool is named in the row). A stage missing its key cannot have measured the
     target, so no zero from it may be read as a result about the target.
  2. the stage's own phase record, when it says not_configured -> not_configured.
  3. the phase record says error/partial/aborted -> broken.
  4. the phase record says empty -> empty.
  5. a positive count -> ok.
  6. no artifact and no record -> absent.
  7. anything left (a zero nobody explained) -> broken. An unexplained zero is a
     defect in the stage, not evidence about the target.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

NOT_CONFIGURED = "not_configured"
BROKEN = "broken"
EMPTY = "empty"
# A fifth state (2026-12-16): the tool ran, declined the input, and said so. It is not empty -
# nothing about the target was measured - and it is not broken either, because the tool worked
# as designed. Corsy said " - No valid URLs to test." over a 23-URL feed and this module printed
# "empty - the stage left its output file empty and recorded no failure".
REFUSED = "refused"
# A sixth state (2026-12-17): the runner stopped the tool at its wall-clock budget, so it covered part of
# its input. It is not `empty` - that word is a measurement over the whole input - and it is not `broken`,
# because the tool did what it was given time to do. The sentence carries both numbers.
CUT_SHORT = "cut_short"
ABSENT = "absent"
OK = "ok"

STATES = (NOT_CONFIGURED, BROKEN, EMPTY, CUT_SHORT, ABSENT, OK)

# Phase-record statuses that mean "this stage ran and did not finish its job".
BROKEN_STATUSES = {"error", "partial", "failed", "failure", "aborted", "timeout", "timed_out"}
# Phase-record statuses that mean "the stage never got to work".
NOT_WORKED_STATUSES = {"skipped", "skipped_starved", "cancelled", "not_run", "no_run"}

ICON = {
    NOT_CONFIGURED: "\u26aa",  # white circle: nothing was measured
    BROKEN: "\U0001f534",      # red: a stage that had input produced nothing
    EMPTY: "\u2705",           # green: measured, and the answer is nothing here
    CUT_SHORT: "\u23f3",      # hourglass: part of the input covered, and the stage says how much
    ABSENT: "\u26aa",
    OK: "\u2705",
}


def _norm(label: str) -> str:
    """Row labels carry a computed tail, e.g. 'ASN/CIDR ... (source: none)'."""
    return label.split(" (")[0].strip()


class Stage:
    """What a funnel row needs in order to say which kind of zero it is."""

    __slots__ = ("label", "phase", "artifact", "tools", "env", "env_mode", "source")

    def __init__(
        self,
        label: str,
        phase: Optional[str] = None,
        artifact: Optional[str] = None,
        tools: Sequence[str] = (),
        env: Sequence[str] = (),
        env_mode: str = "all",
        source: Optional[str] = None,
    ) -> None:
        self.label = label
        self.phase = phase
        self.artifact = artifact
        self.tools = tuple(tools)
        self.env = tuple(env)
        self.env_mode = env_mode
        # source: where a non-file measurement lives (url_sources_health key, etc.)
        self.source = source


# --- The table -------------------------------------------------------------------
# One row per stage the funnel prints. `tools` and `env` are what the stage needs in
# order to be configured at all; naming them here is what lets a zero carry the name
# of the thing that was missing instead of a flag underneath the table.
STAGES: List[Stage] = [
    Stage("Raw candidate names (subfinder+assetfinder+crt.sh+brute)",
          phase="subdomain_enumeration", artifact=".tmp/raw_subs.txt", tools=("subfinder",)),
    Stage("DNS-confirmed subdomains", phase="dns_resolve",
          artifact="subdomains/resolved.txt", tools=("dnsx",)),
    Stage("Permutation-discovered subdomains",
          artifact="subdomains/permutations_resolved.txt", tools=("alterx",)),
    Stage("Total confirmed subdomains", artifact="subdomains/all_subs.txt"),
    Stage("Live hosts (httpx)", phase="live_probe", artifact="live/live.txt", tools=("httpx",)),
    Stage("Collected URLs", phase="url_collection", artifact="urls/all.txt"),
    Stage("JS files analyzed (round 1, crawled)", phase="js_analysis", artifact="js/files.txt"),
    Stage("JS files found via recursive discovery (round 2)",
          artifact="js/files_discovered.txt"),
    Stage("IDOR candidates (numeric-id URLs)", artifact="js/idor_candidates.txt"),
    Stage("Source maps found (from JS URLs)", artifact="source_maps/found.txt"),
    Stage("Gitleaks findings (JS bodies)", artifact="js_deep/gitleaks_findings.json",
          tools=("gitleaks",)),
    Stage("Amass raw candidates (passive)", artifact="subdomains/amass.txt", tools=("amass",)),
    Stage("LinkFinder endpoints (from JS bodies)", artifact="js_deep/linkfinder_endpoints.txt"),
    Stage("SecretFinder secrets (from JS bodies)", artifact="js_deep/secretfinder_secrets.txt"),
    Stage("Cariddi findings (endpoints/secrets/extensions)",
          artifact="js_deep/cariddi_findings.txt", tools=("cariddi",)),
    Stage("TruffleHog findings (JS bodies)",
          artifact="js_deep/trufflehog_findings.jsonl", tools=("trufflehog",)),
    Stage("Mantra API-key findings (JS/HTML)",
          artifact="js_deep/mantra_findings.txt", tools=("mantra",)),
    Stage("Arjun hidden parameters", artifact="targeted/arjun_params.txt", tools=("arjun",)),
    Stage("Dalfox XSS findings", artifact="targeted/dalfox_xss.txt", tools=("dalfox",)),
    Stage("Corsy CORS findings", artifact="targeted/corsy_findings.txt", tools=("corsy",)),
    Stage("Subzy takeover findings (2nd opinion)",
          artifact="targeted/subzy_takeover.txt", tools=("subzy",)),
    Stage("CRLFuzz findings", artifact="targeted/crlfuzz_findings.txt", tools=("crlfuzz",)),
    Stage("Nuclei findings", phase="nuclei", artifact="nuclei/findings.jsonl"),
    Stage("WAF fingerprint hits", artifact="waf_bypass/waf_fingerprint.txt", tools=("wafw00f",)),
    Stage("Path-encoding WAF bypass findings", artifact="waf_bypass/path_bypass.txt",
          env=("ENABLE_WAF_BYPASS",)),
    Stage("Direct-origin WAF bypass findings", artifact="waf_bypass/origin_bypass.txt",
          env=("ENABLE_WAF_BYPASS",)),
    Stage("IP-spoofing header bypass findings", artifact="waf_bypass/ip_spoof_bypass.txt",
          env=("ENABLE_WAF_BYPASS",)),
    Stage("ASN/CIDR-derived candidates", phase="asn_discovery",
          artifact="subdomains/asn_ips.txt", tools=("asnmap",), env=("PDCP_API_KEY",)),

    # --- the URL collectors, each one its own row -------------------------------
    # These used to exist only as numbers inside a single "Collected URLs" line and
    # a breakdown sentence in the step log, so a passive source that returned
    # nothing was indistinguishable from a passive source that never ran.
    Stage("Passive archive: wayback", source="wayback", phase="url_collection"),
    Stage("Passive archive: wayback JS (CDX)", source="wayback_js", phase="url_collection"),
    Stage("Passive archive: gau", source="gau", phase="url_collection", tools=("gau",)),
    Stage("Passive archive: waymore", source="waymore", phase="url_collection",
          tools=("waymore",)),
    Stage("Passive archive: otx", source="otx", phase="url_collection"),
    Stage("Passive archive: urlscan", source="urlscan", phase="url_collection"),
    Stage("HTML extraction from live hosts", source="html_extract", phase="url_collection"),

    # --- the non-recon stages that also print a number ---------------------------
    Stage("Toolchain (tools this run depends on)", phase="toolchain"),
    Stage("AI report findings section", phase="ai_report",
          env=("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY",
               "OPENAI_API_KEY", "CEREBRAS_API_KEY", "TOKENROUTER_API_KEY",
               "EXPERIENTIAL_LABS_API_KEY"), env_mode="any"),
    # These three have no phase record and no artefact of their own: they are judged on
    # whether the thing they need is present, and that is the whole of what they can say.
    Stage("Authenticated surface (AUTH_COOKIE/AUTH_HEADER)",
          env=("AUTH_COOKIE", "AUTH_HEADER"), env_mode="any"),
    Stage("Passive enrichment keys (waymore)",
          env=("URLSCAN_API_KEY", "VIRUSTOTAL_API_KEY"), env_mode="any"),
    Stage("Run notification (Discord)", env=("DISCORD_WEBHOOK",)),
]

BY_LABEL: Dict[str, Stage] = {s.label: s for s in STAGES}
BY_NORM: Dict[str, Stage] = {_norm(s.label): s for s in STAGES}


def render(state: str, missing: Iterable[str] = (), limit: int = 4) -> str:
    """The cell a row prints. A state, plus the name of what was missing.

    The names are capped so a row stays readable when a stage needs eight provider
    keys; the full list is always in the flag and in meta/run_states.json.
    """
    if state == NOT_CONFIGURED:
        names = [m for m in missing if m]
        if not names:
            return NOT_CONFIGURED
        if len(names) > limit:
            extra = len(names) - limit
            return f"{NOT_CONFIGURED} ({', '.join(names[:limit])} +{extra} more)"
        return f"{NOT_CONFIGURED} ({', '.join(names)})"
    return state


class RunStates:
    """Reads one results directory and can answer 'which kind of zero is this?'."""

    def __init__(self, results_dir: str, env: Optional[Dict[str, str]] = None) -> None:
        self.rd = Path(results_dir)
        self.env = dict(os.environ if env is None else env)
        self._phases = self._load_phases()
        self._sources = self._load_json("meta/url_sources_health.json")
        self._tool_results = self._load_tool_results()
        self._toolchain = self._load_json("meta/toolchain.json")
        self._auth = self._load_json("meta/auth_surface.json")
        self._ai = self._read("meta/ai_provider_used.txt").strip()
        self._aborted = self._load_aborted()
        self._overrides: Dict[str, Tuple[str, List[str], str]] = {}

    # --- loaders ---------------------------------------------------------------
    def _read(self, rel: str) -> str:
        try:
            return (self.rd / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def _load_json(self, rel: str) -> Dict[str, Any]:
        try:
            data = json.loads(self._read(rel))
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def _load_aborted(self) -> Dict[str, str]:
        """Phases whose bounded tool call was killed at its cap (logs/timeouts.tsv)."""
        out: Dict[str, str] = {}
        for line in self._read("logs/timeouts.tsv").splitlines():
            parts = line.split("\t")
            if len(parts) >= 5 and parts[4].strip() == "ABORTED":
                out.setdefault(parts[0].strip(), parts[5].strip() if len(parts) > 5 else "")
        return out

    def _load_phases(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        pdir = self.rd / "meta" / "phases"
        if not pdir.is_dir():
            return out
        for p in sorted(pdir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                out[str(data.get("phase") or p.stem)] = data
        return out

    # --- requirements ----------------------------------------------------------
    def set_override(self, label: str, state: str, reason: str = "",
                     missing: Iterable[str] = ()) -> None:
        """Let another instrument state a row's state, in this vocabulary.

        The anchor check (scripts/input_guard.py) answers a different question - was
        this count over an input? - and answered it in its own words (NOT RUN,
        UNANCHORED). Same facts, one vocabulary: a stage with no input is `absent`, a
        stage that found nothing over a real input is `empty`, a stage whose input
        vanished under it is `broken`.
        """
        self._overrides[_norm(label)] = (state, list(missing), reason)

    def missing_requirements(self, stage: Stage) -> List[str]:
        missing: List[str] = []
        if stage.env:
            absent = [v for v in stage.env if not self.env.get(v)]
            if stage.env_mode == "all" or len(absent) == len(stage.env):
                missing.extend(absent)
        for tool in stage.tools:
            if shutil.which(tool) is None:
                missing.append(tool)
        return missing

    def artifact_count(self, stage: Stage) -> Optional[int]:
        if not stage.artifact:
            return None
        p = self.rd / stage.artifact
        if not p.is_file():
            return None
        try:
            return sum(1 for line in p.open(errors="ignore") if line.strip())
        except OSError:
            return None

    # --- classification --------------------------------------------------------
    def resolve(
        self,
        label: str,
        count: Optional[int] = None,
        absent: Optional[bool] = None,
    ) -> Tuple[str, List[str], str]:
        """Return (state, missing names, reason)."""
        stage = BY_LABEL.get(label) or BY_NORM.get(_norm(label))
        missing = self.missing_requirements(stage) if stage else []

        if stage is not None and stage.label.startswith("Toolchain"):
            return self._toolchain_state()

        # An instrument that measured the row's input outranks a file count, but not
        # a missing requirement: a stage without its tool still cannot have measured.
        ov = self._overrides.get(_norm(label))
        if ov is not None:
            return ov[0], ov[1], ov[2]

        # A source-backed row carries its own verdict from the collector.
        if stage is not None and stage.source:
            return self._resolve_source(stage, count, absent)

        if count is None:
            count = self.artifact_count(stage) if stage is not None else None
        if absent is None:
            absent = count is None

        phase = self._phases.get(stage.phase) if stage and stage.phase else None
        has_artifact = bool(stage and stage.artifact)

        # 1. a missing requirement outranks every reading of the target
        if missing:
            return NOT_CONFIGURED, missing, self._missing_reason(stage, missing, phase)

        # 2. the stage's own record
        if phase is not None:
            status = str(phase.get("status") or "").strip().lower()
            detail = str(phase.get("detail") or "").strip()
            if status == NOT_CONFIGURED:
                return NOT_CONFIGURED, self._names_from_detail(detail, stage), detail
            if status in BROKEN_STATUSES:
                return BROKEN, [], detail or f"phase status={status}"
            if status in NOT_WORKED_STATUSES:
                return ABSENT, [], detail or f"phase status={status}"
            if status == EMPTY:
                # An "empty" written while a key was absent is the exact defect this
                # module exists to stop; the requirement check above already caught it.
                if count:
                    return OK, [], detail
                return EMPTY, [], detail or "ran, target has nothing here"
            if status == "ok":
                if has_artifact and not count:
                    # The stage said ok and left nothing. That is the shape of the
                    # emptied-file defect (urls/all.txt held 661 and then 0), so it is
                    # reported as broken with the phase's own words, not as a clean empty.
                    return BROKEN, [], (
                        "the stage reported ok but left nothing: "
                        + (detail or "no detail")
                    )
                # ok, and there is nothing here to count: a report written, a plan
                # produced. Not a zero, and not a state that needs a number.
                return OK, [], detail

        # 3. a positive count is a count
        if count:
            return OK, [], ""

        # 3b. a stage that leaves no artefact and has no phase record is judged on its
        #     requirements alone: if they are all present it was configured, and there
        #     is no output to count. (An AI provider, an auth cookie, a webhook.)
        if stage is not None and not stage.artifact and not stage.phase:
            return OK, [], "configured: no output artefact of its own"

        # 4. a tool that was killed at its cap did not finish, whatever its file says
        if stage is not None and stage.phase and stage.phase in self._aborted:
            return BROKEN, [], (
                "its tool was killed at its cap (logs/timeouts.tsv: ABORTED) - it did "
                "not complete one pass: " + self._aborted[stage.phase]
            )

        # 5. nothing at all
        if absent:
            return ABSENT, [], "no output and no phase record for this stage"

        # 6. a file with nothing in it, and no record of a failure
        #    This is a measurement: the tool ran, wrote its output, and the target has
        #    nothing there. It is the weakest of the four states, and the funnel's own
        #    reds (a stage that had input and produced nothing) still fire above it -
        #    but calling every such row "broken" would make the word useless.
        # 6b. an empty file plus the tool's own record: a crash is not a measurement, and a
        #     tool that said it tested nothing did not measure the target either.
        for tool in (stage.tools if stage is not None else ()):
            row = self._tool_results.get(tool)
            if not row:
                continue
            if row.get("status") == "cut_short":
                return CUT_SHORT, [], (
                    row.get("cut_short")
                    or "the tool was stopped at its budget before it finished the input"
                )
            if row.get("status") == "error":
                return BROKEN, [], (
                    "the tool exited %s over this stage's input - its empty file is not a "
                    "result: %s" % (row.get("tool_exit"), (row.get("tool_said") or "").strip()[:200])
                )
            if row.get("status") == "refused":
                return REFUSED, [], (
                    "the tool refused its input and said so: \"%s\""
                    % ((row.get("tool_said") or "").strip()[:200])
                )
        return EMPTY, [], "the stage left its output file empty and recorded no failure"

    def cell_for(self, label: str, count: Optional[int] = None) -> str:
        """The exact text a row prints, including the positive-count case."""
        state, missing, _reason = self.resolve(label, count)
        if state != OK:
            return render(state, missing)
        stage = BY_LABEL.get(label) or BY_NORM.get(_norm(label))
        if stage is not None and stage.label.startswith("Toolchain"):
            start = len(self._toolchain.get("missing_at_start") or [])
            checked = self._toolchain.get("checked") or "?"
            return f"ok ({start} of {checked} installed during the run)"
        if stage is not None and stage.source:
            rec = (self._sources.get("sources") or {}).get(stage.source or "") or {}
            n = count if count is not None else int(rec.get("count") or 0)
            return f"ok ({n})"
        n = count if count is not None else self.artifact_count(stage)
        return f"ok ({n})" if n is not None else "ok"

    def _load_tool_results(self) -> Dict[str, dict]:
        """The last result row per tool, from the input guard's own ledger.

        An empty output file plus "no recorded failure" was read as a measurement about the
        target. The ledger is where the tool's exit status and its own refusal sentence live,
        so a stage that crashed or refused is answered from there before the file is believed.
        """
        out: Dict[str, dict] = {}
        path = self.rd / "meta" / "stage_inputs.jsonl"
        if not path.is_file():
            return out
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("kind") != "result":
                    continue
                stage = str(row.get("stage") or "")
                tool = stage.rsplit("/", 1)[-1]
                if tool:
                    out[tool] = row
        except OSError:
            return out
        return out

    def _toolchain_state(self) -> Tuple[str, List[str], str]:
        if not self._toolchain:
            return ABSENT, [], "the run wrote no toolchain record (meta/toolchain.json)"
        start = list(self._toolchain.get("missing_at_start") or [])
        after = list(self._toolchain.get("missing_after_install") or [])
        checked = self._toolchain.get("checked")
        if after:
            return NOT_CONFIGURED, after, (
                f"{len(start)} tool(s) were absent at the start and {len(after)} are still "
                f"absent after install: {', '.join(after)}"
            )
        return OK, [], (
            f"{len(start)} of {checked} tool(s) were absent at the start of the run and "
            f"were installed before the stages that need them"
        )

    def _resolve_source(
        self, stage: Stage, count: Optional[int], absent: Optional[bool]
    ) -> Tuple[str, List[str], str]:
        rec = (self._sources.get("sources") or {}).get(stage.source or "")
        if count is None:
            count = int(rec.get("count") or 0) if rec else self.artifact_count(stage)
        if rec:
            state = str(rec.get("state") or "").strip().lower()
            if state not in STATES:
                # schema v1 wrote SOURCE_FAILED / SOURCE_EMPTY; map them, so a run that
                # used the older writer still gets a state instead of a bare count.
                legacy = str(rec.get("status") or "").upper()
                state = {"OK": OK, "SOURCE_EMPTY": EMPTY, "SOURCE_FAILED": BROKEN}.get(
                    legacy, "")
            reason = str(rec.get("reason") or rec.get("detail") or "").strip()
            if state in STATES:
                return state, list(rec.get("missing") or []), reason
        # No per-source record: fall back to the artifact and the phase.
        return self.resolve_fallback(stage, count, absent)

    def resolve_fallback(
        self, stage: Stage, count: Optional[int], absent: Optional[bool]
    ) -> Tuple[str, List[str], str]:
        missing = self.missing_requirements(stage)
        if missing:
            return NOT_CONFIGURED, missing, "required by this collector and not present"
        if count is None or absent:
            return ABSENT, [], "the collector left no output and no record"
        if count:
            return OK, [], ""
        return BROKEN, [], "the collector produced nothing and recorded no reason"

    def _names_from_detail(self, detail: str, stage: Optional[Stage]) -> List[str]:
        """Pull the missing name out of a phase detail so the row can print it."""
        if stage is not None:
            hits = [v for v in stage.env if v and v in detail]
            hits += [t for t in stage.tools if t and t in detail]
            if hits:
                return hits
        # "never invoked: missing tool(s): cariddi, trufflehog" / "... PDCP_API_KEY ..."
        for marker in ("missing tool(s):", "none of these tools present:", "missing:"):
            if marker in detail:
                tail = detail.split(marker, 1)[1]
                names = [n.strip() for n in tail.replace(";", ",").split(",") if n.strip()]
                if names:
                    return names
        upper = [w.strip(" .,;:()") for w in detail.replace(",", " ").split()]
        return [w for w in upper if w.isupper() and len(w) > 3 and "_" in w]

    def _missing_reason(
        self, stage: Optional[Stage], missing: List[str], phase: Optional[Dict[str, Any]]
    ) -> str:
        names = ", ".join(missing)
        if stage is not None and stage.label.startswith("Toolchain"):
            return self._toolchain_reason(missing)
        if stage is not None and stage.env_mode == "any" and stage.env:
            return (
                f"needs any one of {names}; none is set. The stage cannot have measured "
                f"the target, so its zero is not a result about the target"
            )
        return (
            f"needs {names}, which this run does not have. The stage cannot have "
            f"measured the target, so its zero is not a result about the target"
        )

    def _toolchain_reason(self, missing: List[str]) -> str:
        start = self._toolchain.get("missing_at_start") or []
        after = self._toolchain.get("missing_after_install") or missing
        return (
            f"missing at the start of the run: {', '.join(start) if start else 'none'}"
            f" - still missing after install: {', '.join(after) if after else 'none'}"
        )

    # --- whole run -------------------------------------------------------------
    def classify_all(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for stage in STAGES:
            if stage.source:
                count = None
            else:
                count = self.artifact_count(stage)
            state, missing, reason = self.resolve(stage.label, count)
            out[stage.label] = {
                "state": state,
                "missing": missing,
                "reason": reason,
                "count": count,
                "cell": render(state, missing),
            }
        return out

    def counts(self) -> Dict[str, int]:
        res = {s: 0 for s in STATES}
        for row in self.classify_all().values():
            res[row["state"]] = res.get(row["state"], 0) + 1
        return res

    def summary(self) -> str:
        rows = self.classify_all()
        n = {s: [] for s in STATES}
        for label, row in rows.items():
            n[row["state"]].append(label)
        lines = [
            "**Run states: not_configured %d \u00b7 broken %d \u00b7 empty %d \u00b7 cut short %d "
            "\u00b7 absent %d \u00b7 measured %d**" % (
                len(n[NOT_CONFIGURED]), len(n[BROKEN]), len(n[EMPTY]), len(n[CUT_SHORT]),
                len(n[ABSENT]), len(n[OK])),
            "",
            "A clean run is not one where every count is zero. It is one where nothing "
            "is not_configured or broken: `empty` is a measurement, the other two are not.",
        ]
        for state in (NOT_CONFIGURED, BROKEN, CUT_SHORT, EMPTY, ABSENT):
            if not n[state]:
                continue
            named = []
            for label in n[state]:
                cell = rows[label]["cell"]
                named.append(f"{_norm(label)} = {cell}" if state == NOT_CONFIGURED else _norm(label))
            lines.append("")
            lines.append(f"- **{state} ({len(n[state])})**: " + "; ".join(named))
        return "\n".join(lines)

    def write(self) -> Path:
        rows = self.classify_all()
        payload = {
            "schema": "bugbountyci.run_states.v1",
            "counts": {s: sum(1 for r in rows.values() if r["state"] == s) for s in STATES},
            "stages": rows,
            "rule": "a row that prints a number instead of a state is a defect in the row",
        }
        out = self.rd / "meta" / "run_states.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Say which kind of zero each stage is.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--json", action="store_true", help="print the JSON payload")
    ap.add_argument("--table", action="store_true", help="print markdown table rows")
    args = ap.parse_args(argv)

    rs = RunStates(args.results_dir)
    rs.write()
    if args.json:
        print(json.dumps(json.loads((rs.rd / "meta" / "run_states.json").read_text()), indent=2))
        return 0
    if args.table:
        for label, row in rs.classify_all().items():
            print(f"| {ICON[row['state']]} | {label} | {row['cell']} |")
        return 0
    print(rs.summary())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
