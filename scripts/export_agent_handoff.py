#!/usr/bin/env python3
"""Export a BugBountyCI run as the shared lifecycle handoff.

Output (under --out):
  target_profile.json  assets.jsonl  leads.jsonl  evidence.json  run_meta.json
  handoff.json         README.md

The contract is Agentic-Bug-Hunter's `schemas/lifecycle.schema.json`.
This script is read-only over results/ and never confirms a finding.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
SCHEMA_VERSION = "1.1"
SEVERITIES = {"info", "low", "medium", "high", "critical"}
CONFIDENCES = {"low", "medium", "high"}
# Producers may only say these. verified_candidate and reported are set by the gate and a human.
PRODUCER_STATUSES = {"new", "investigating", "parked", "killed"}
PHASE_MAP = {"OK": "OK", "SUCCESS": "OK", "PASS": "OK", "PASSED": "OK", "EMPTY_VALID": "EMPTY_VALID",
             "PARTIAL": "PARTIAL", "ERROR": "ERROR", "FAILED": "ERROR", "FAIL": "ERROR",
             "NOT_RUN": "NOT_RUN", "SKIPPED": "NOT_RUN"}

LEAD_CANDIDATES = (
    "extracted/triage/leads.jsonl",
    "triage/leads.jsonl",
    "extracted/findings.jsonl",
)
ASSET_CANDIDATES = (
    "live/hostname_targets.txt",
    "live/live.txt",
    "urls/all.txt",
    "subdomains/all_subs.txt",
)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            rows.append({"raw": line})
    return rows


def find_first(results: Path, names: tuple[str, ...]) -> Path | None:
    for name in names:
        path = results / name
        if path.exists():
            return path
    for name in names:
        matches = list(results.rglob(Path(name).name))
        if matches:
            return matches[0]
    return None


def scope_hash(scope: list[str]) -> str:
    """Same rule as lifecycle/validate_handoff.py: sorted, lower-cased, de-duplicated."""
    norm = sorted({s.strip().lower() for s in scope if s.strip()})
    return hashlib.sha256("\n".join(norm).encode()).hexdigest()


def lead_id(dedupe_key: str) -> str:
    return hashlib.sha256(dedupe_key.encode()).hexdigest()[:16]


def read_phase_health(results: Path) -> dict:
    """meta/phases/*.json -> {phase: OK|EMPTY_VALID|PARTIAL|ERROR|NOT_RUN}.

    ASSUMPTION: each file has a status/state/verdict string. Unrecognised values become
    PARTIAL (never OK), so a format change cannot make a broken run look healthy.
    """
    health = {}
    for path in sorted((results / "meta" / "phases").glob("*.json")) if (results / "meta" / "phases").is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            health[path.stem] = "ERROR"
            continue
        raw = ""
        if isinstance(data, dict):
            raw = str(data.get("status") or data.get("state") or data.get("verdict") or "").upper()
        health[path.stem] = PHASE_MAP.get(raw, "PARTIAL")
    return health


def normalize_lead(row: dict, index: int) -> dict:
    raw_id = row.get("id") or row.get("dedupe_key") or f"lead-{index}"
    key = str(row.get("dedupe_key") or raw_id)
    sev = str(row.get("severity") or "info").lower()
    conf = str(row.get("confidence") or "low").lower()
    status = str(row.get("status") or "new").lower()
    return {
        "id": lead_id(key),
        "host": str(row.get("host") or "").lower(),
        "class": str(row.get("class") or row.get("type") or "unknown"),
        "title": str(row.get("title") or row.get("signal") or row.get("type") or "lead"),
        "severity": sev if sev in SEVERITIES else "info",
        "confidence": conf if conf in CONFIDENCES else "low",
        "status": status if status in PRODUCER_STATUSES else "new",
        "source": str(row.get("source") or "BugBountyCI"),
        # The path to the artefact, not the tool's sentence about it. Until 2026-12-15 this read `evidence`,
        # which for every lead the triage step writes is a line of tool output, so no lead could ever carry
        # an evidence row and the handoff shipped nothing. An explicit path field wins; `evidence` is still
        # read for producers that put a real relative path there.
        "_evidence_path": str(row.get("_evidence_path") or row.get("evidence_path") or row.get("evidence") or ""),
        "dedupe_key": key,
        "next_action": str(row.get("next_action") or "verify scope and reproduce"),
        "x": {"never_auto_confirmed": True, "producer_lead_id": str(raw_id)},
    }


def refusal_summary(refused: list) -> str:
    """The sentence that goes beside the lead count, so a smaller number is read as a better standard.

    On 2026-12-15 all 296 leads were refused once host and evidence became required, and 0 is the true count of what
    was reproducible. A number that falls for that reason must carry its reason or the next reader concludes the
    pipeline broke.
    """
    if not refused:
        return ""
    total = len(refused)
    # The two facts are read from the lead itself, not from whichever gate refused it first: a lead refused for naming
    # no host usually carried no evidence either, and a sentence that mentions only the first reason understates it.
    no_host = sum(1 for r in refused if not r.get("had_host", True))
    out_of_scope = sum(1 for r in refused if str(r.get("reason", "")).startswith("host out of scope"))
    no_evidence = sum(1 for r in refused if not r.get("had_evidence", True))
    parts = []
    if no_host:
        parts.append("none named a host" if no_host == total else f"{no_host} named no host")
    if out_of_scope:
        parts.append("every host was out of scope" if out_of_scope == total
                     else f"{out_of_scope} named a host outside the scope")
    if no_evidence:
        parts.append("none carried evidence" if no_evidence == total else f"{no_evidence} carried no evidence")
    if not parts:
        return f"{total} lead(s) refused: see leads-refused.jsonl"
    return f"{total} lead(s) refused: " + " and ".join(parts)


def build(results: Path, target: str, platform: str, program: str,
          scope_file: Path | None, technologies: list[dict], run_url: str,
          authorized: bool = False, refused_out: list | None = None) -> dict:
    lead_path = find_first(results, LEAD_CANDIDATES)
    leads = [normalize_lead(row, i) for i, row in enumerate(read_jsonl(lead_path) if lead_path else [])]
    deduped = {}
    for lead in leads:
        deduped.setdefault(lead["dedupe_key"], lead)
    leads = list(deduped.values())

    asset_path = find_first(results, ASSET_CANDIDATES)
    assets = []
    seen = set()
    if asset_path:
        for line in asset_path.read_text(encoding="utf-8", errors="replace").splitlines():
            host = line.strip().split()[0] if line.strip() else ""
            if not host or host in seen:
                continue
            seen.add(host)
            assets.append({
                "host": host,
                "source": str(asset_path.name),
                "first_seen": datetime.now(timezone.utc).date().isoformat(),
                "scope_status": "in_scope" if scope_file and host_matches_scope(host, scope_file) else "unknown",
            })
            if len(assets) >= 500:
                break

    scope = []
    if scope_file and scope_file.exists():
        scope = [line.strip() for line in scope_file.read_text(encoding="utf-8", errors="replace").splitlines()
                 if line.strip() and not line.strip().startswith("#")]

    in_scope_hosts = {a["host"] for a in assets if a["scope_status"] == "in_scope"}
    known_hosts = {a["host"] for a in assets}
    evidence = []
    kept: list = []
    refused: list = refused_out if refused_out is not None else []
    for lead in leads:
        rel = lead.pop("_evidence_path", "")
        lead["evidence_ref"] = []
        # A lead only gets an evidence row when a real artifact file is hashed.
        # The old exporter hashed the reference string itself, which proves nothing.
        art = (results / rel) if rel else None
        if art is not None and art.is_file() and results.resolve() in art.resolve().parents:
            ev_id = f"ev-{lead['id']}"
            evidence.append({
                "id": ev_id,
                "type": "artifact",
                "ref": str(art.resolve().relative_to(results.resolve())),
                "sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
                "status": "LEAD",
            })
            lead["evidence_ref"] = [ev_id]
        # A lead that cannot name the host it came from is not a lead: the hunt's first move on it would be to
        # rediscover which asset it meant. On 2026-12-15 this loop popped the host off every lead whose host was not in
        # the in-scope asset set and kept the lead, so the handoff carried 296 leads and not one of them named a host.
        host = str(lead.get("host") or "").strip()
        if not host:
            refused.append({"dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": False, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": "no host: the lead cannot name the asset it came from"})
            continue
        # The shared validator refuses a lead whose host is not an in-scope asset by raising, and main() turns that
        # into a failed export: with no --scope-file every asset is `unknown`, so one such lead used to cost the
        # whole handoff. The rule is applied here instead, per lead, so the rest of the run still ships and the
        # refusal is named in leads-refused.jsonl.
        if assets and host not in known_hosts:
            refused.append({"dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": f"host is not an asset of this run: {host}"})
            continue
        if in_scope_hosts and host not in in_scope_hosts:
            refused.append({"dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": f"host out of scope: {host}"})
            continue
        # A lead with nothing to check it against is a conclusion without a proof. On 2026-12-15 all 296 leads went
        # out with `evidence_ref: []` and `evidence.json: []`, so the next stage had nothing to reproduce from.
        if not lead.get("evidence_ref"):
            refused.append({"dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": False,
                            "reason": "no evidence: nothing to check the lead against"})
            continue
        kept.append(lead)

    leads = kept
    return {
        "schema_version": SCHEMA_VERSION,
        "target_profile": {
            "target": target,
            "scope": scope,
            "platform": platform,
            "program": program,
            "technologies": technologies,
            "known_issues": [],
            "scope_hash": scope_hash(scope),
            "authorization": "AUTHORIZED" if (authorized and scope) else "UNKNOWN",
        },
        "assets": assets,
        "leads": leads,
        "evidence": evidence,
        "run_meta": {
            "run_id": results.name,
            "target": target,
            "producer": "BugBountyCI",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "producer_version": (os.environ.get("GITHUB_SHA") or "unknown")[:12],
            "scope_hash": scope_hash(scope),
            "phase_health": read_phase_health(results),
            "run_url": run_url,
            "artifact": str(results),
        },
    }


def host_matches_scope(host: str, scope_file: Path) -> bool:
    host = host.lower().lstrip("*.")
    for line in scope_file.read_text(encoding="utf-8", errors="replace").splitlines():
        rule = line.strip().lower()
        if not rule or rule.startswith("#"):
            continue
        rule = rule.lstrip("*.")
        if host == rule or host.endswith("." + rule):
            return True
    return False


def validate(handoff: dict, scope_file: Path | None = None) -> None:
    """Fail the export on any contract problem (shared validator, vendored in scripts/lifecycle)."""
    from lifecycle.validate_handoff import validate as shared_validate
    local = None
    if scope_file and scope_file.exists():
        local = [l.strip() for l in scope_file.read_text(encoding="utf-8", errors="replace").splitlines()
                 if l.strip() and not l.strip().startswith("#")]
    problems = shared_validate(handoff, local)
    if problems:
        raise ValueError("; ".join(f"{c}: {d}" for c, d in problems))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", required=True, help="results/<TIMESTAMP> directory")
    parser.add_argument("--target", required=True)
    parser.add_argument("--out", required=True, help="output handoff directory")
    parser.add_argument("--platform", default="unknown")
    parser.add_argument("--program", default="")
    parser.add_argument("--scope-file", default="scope.txt")
    parser.add_argument("--tech", default="", help="comma-separated vendor:product pairs")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--authorized", action="store_true", help="scope file is the program's written scope (sets authorization=AUTHORIZED)")
    args = parser.parse_args()

    results = Path(args.results)
    if not results.exists():
        parser.error(f"results directory not found: {results}")
    technologies = []
    for pair in args.tech.split(","):
        if not pair.strip():
            continue
        vendor, _, product = pair.partition(":")
        technologies.append({"vendor": vendor.strip(), "product": product.strip()})

    refused: list = []
    handoff = build(results, args.target, args.platform, args.program,
                    Path(args.scope_file) if args.scope_file else None,
                    technologies, args.run_url, args.authorized, refused_out=refused)
    validate(handoff, Path(args.scope_file) if args.scope_file else None)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "handoff.json").write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")
    (out / "target_profile.json").write_text(json.dumps(handoff["target_profile"], indent=2) + "\n", encoding="utf-8")
    (out / "run_meta.json").write_text(json.dumps(handoff["run_meta"], indent=2) + "\n", encoding="utf-8")
    (out / "evidence.json").write_text(json.dumps(handoff["evidence"], indent=2) + "\n", encoding="utf-8")
    (out / "assets.jsonl").write_text("".join(json.dumps(a) + "\n" for a in handoff["assets"]), encoding="utf-8")
    (out / "leads.jsonl").write_text("".join(json.dumps(l) + "\n" for l in handoff["leads"]), encoding="utf-8")
    if refused:
        (out / "leads-refused.jsonl").write_text("".join(json.dumps(r) + "\n" for r in refused), encoding="utf-8")
    (out / "README.md").write_text(
        f"# Agent handoff — {args.target}\n\n"
        f"- producer: BugBountyCI\n- run: {results.name}\n"
        f"- assets: {len(handoff['assets'])}\n- leads: {len(handoff['leads'])}\n"
        f"- evidence: {len(handoff['evidence'])}\n"
        + (f"- {refusal_summary(refused)}\n" if refused else "")
        + "\n"
        "Consume with `bughunter/tools/handoff_ingest.py` in Agentic-Bug-Hunter.\n",
        encoding="utf-8",
    )
    print(f"[+] handoff: {out} (assets={len(handoff['assets'])}, leads={len(handoff['leads'])}, "
          f"refused={len(refused)})")
    if refused:
        print(f"[!] {refusal_summary(refused)} - a lead the hunt cannot reproduce is not shipped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

