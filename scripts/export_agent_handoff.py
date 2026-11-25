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
from datetime import datetime, timezone
from pathlib import Path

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


def run_date_from_summary(results: Path) -> str | None:
    """Best-effort run date from the results dir's summary.md ('Last Updated: ...').

    Returns an ISO date (YYYY-MM-DD) or None when unavailable. Used so exported
    first_seen reflects the actual run instead of the export time.
    """
    summary = results / "summary.md"
    if not summary.exists():
        matches = list(results.rglob("summary.md"))
        if not matches:
            return None
        summary = matches[0]
    try:
        for line in summary.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.lower().startswith("last updated:"):
                stamp = line.split(":", 1)[1].strip()
                return datetime.fromisoformat(stamp.replace("Z", "+00:00")).date().isoformat()
    except (ValueError, IndexError):
        return None
    return None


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


def normalize_lead(row: dict, index: int) -> dict:
    raw_id = row.get("id") or row.get("dedupe_key") or f"lead-{index}"
    key = row.get("dedupe_key") or raw_id
    return {
        "id": str(raw_id),
        "class": str(row.get("class") or row.get("type") or "unknown"),
        "title": str(row.get("title") or row.get("signal") or row.get("type") or "lead"),
        "severity": str(row.get("severity") or "info").lower(),
        "confidence": str(row.get("confidence") or "medium").lower(),
        "status": str(row.get("status") or "new").lower(),
        "source": str(row.get("source") or "BugBountyCI"),
        "evidence_ref": str(row.get("evidence") or ""),
        "dedupe_key": str(key),
        "next_action": str(row.get("next_action") or "verify scope and reproduce"),
        "never_auto_confirmed": True,
    }


def build(results: Path, target: str, platform: str, program: str,
          scope_file: Path | None, technologies: list[dict], run_url: str) -> dict:
    lead_path = find_first(results, LEAD_CANDIDATES)
    leads = [normalize_lead(row, i) for i, row in enumerate(read_jsonl(lead_path) if lead_path else [])]
    deduped = {}
    for lead in leads:
        deduped.setdefault(lead["dedupe_key"], lead)
    leads = list(deduped.values())

    run_date = run_date_from_summary(results)
    export_date = datetime.now(timezone.utc).date().isoformat()

    asset_path = find_first(results, ASSET_CANDIDATES)
    assets = []
    seen = set()
    if asset_path:
        for line in asset_path.read_text(encoding="utf-8", errors="replace").splitlines():
            host = line.strip().split()[0] if line.strip() else ""
            if not host or host in seen:
                continue
            seen.add(host)
            asset = {
                "host": host,
                "source": str(asset_path.name),
                # Run-level observation context only: the run date proves when
                # this run saw the host, NOT when it was first ever seen.
                "observed_in_run": run_date,
                "observation_source": "run_summary" if run_date else "unknown",
                "scope_status": "in_scope" if scope_file and host_matches_scope(host, scope_file) else "unknown",
            }
            # first_seen is emitted only when a genuine earliest-observation
            # record exists; current results dirs carry none, so it is omitted
            # rather than fabricated from export time or run date.
            assets.append(asset)
            if len(assets) >= 500:
                break

    scope = []
    if scope_file and scope_file.exists():
        scope = [line.strip() for line in scope_file.read_text(encoding="utf-8", errors="replace").splitlines()
                 if line.strip() and not line.strip().startswith("#")]

    evidence = []
    for lead in leads:
        raw = lead.get("evidence_ref", "")
        evidence.append({
            "id": f"ev-{lead['id']}",
            "type": "lead-evidence",
            "ref": raw[:2000],
            "sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "status": "LEAD",
        })

    return {
        "schema_version": "1.0",
        "target_profile": {
            "target": target,
            "scope": scope,
            "platform": platform,
            "program": program,
            "technologies": technologies,
            "known_issues": [],
        },
        "assets": assets,
        "leads": leads,
        "evidence": evidence,
        "run_meta": {
            "run_id": results.name,
            "run_date": run_date,
            "target": target,
            "producer": "BugBountyCI",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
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


def validate(handoff: dict) -> None:
    for section in ("target_profile", "assets", "leads", "evidence", "run_meta"):
        if section not in handoff:
            raise ValueError(f"missing {section}")
    profile = handoff["target_profile"]
    for field in ("target", "scope", "platform", "program", "technologies"):
        if field not in profile:
            raise ValueError(f"target_profile missing {field}")
    for i, lead in enumerate(handoff["leads"]):
        for field in ("id", "class", "severity", "confidence", "status", "source", "dedupe_key"):
            if not lead.get(field):
                raise ValueError(f"leads[{i}] missing {field}")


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

    handoff = build(results, args.target, args.platform, args.program,
                    Path(args.scope_file) if args.scope_file else None,
                    technologies, args.run_url)
    validate(handoff)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "handoff.json").write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")
    (out / "target_profile.json").write_text(json.dumps(handoff["target_profile"], indent=2) + "\n", encoding="utf-8")
    (out / "run_meta.json").write_text(json.dumps(handoff["run_meta"], indent=2) + "\n", encoding="utf-8")
    (out / "evidence.json").write_text(json.dumps(handoff["evidence"], indent=2) + "\n", encoding="utf-8")
    (out / "assets.jsonl").write_text("".join(json.dumps(a) + "\n" for a in handoff["assets"]), encoding="utf-8")
    (out / "leads.jsonl").write_text("".join(json.dumps(l) + "\n" for l in handoff["leads"]), encoding="utf-8")
    (out / "README.md").write_text(
        f"# Agent handoff — {args.target}\n\n"
        f"- producer: BugBountyCI\n- run: {results.name}\n"
        f"- assets: {len(handoff['assets'])}\n- leads: {len(handoff['leads'])}\n"
        f"- evidence: {len(handoff['evidence'])}\n\n"
        "Consume with `bughunter/tools/handoff_ingest.py` in Agentic-Bug-Hunter.\n",
        encoding="utf-8",
    )
    print(f"[+] handoff: {out} (assets={len(handoff['assets'])}, leads={len(handoff['leads'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
