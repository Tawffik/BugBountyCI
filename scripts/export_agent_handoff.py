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

ASSET_CAP = 500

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
        "_evidence_path": str(row.get("evidence") or ""),
        "dedupe_key": key,
        "next_action": str(row.get("next_action") or "verify scope and reproduce"),
        "x": {"never_auto_confirmed": True, "producer_lead_id": str(raw_id)},
    }


def build(results: Path, target: str, platform: str, program: str,
          scope_file: Path | None, technologies: list[dict], run_url: str,
          authorized: bool = False) -> dict:
    lead_path = find_first(results, LEAD_CANDIDATES)
    leads = [normalize_lead(row, i) for i, row in enumerate(read_jsonl(lead_path) if lead_path else [])]
    deduped = {}
    for lead in leads:
        deduped.setdefault(lead["dedupe_key"], lead)
    leads = list(deduped.values())

    asset_path = find_first(results, ASSET_CANDIDATES)
    today = datetime.now(timezone.utc).date().isoformat()

    def in_scope(host: str) -> bool:
        return bool(host and scope_file and scope_file.exists() and host_matches_scope(host, scope_file))

    # A lead's host is an asset, and it is written FIRST, before the live list fills the cap.
    # Until 2026-12-15 the cap was applied to the live list alone, so a lead on the 651st host of a
    # 700-host run arrived at the consumer with no `host` at all - unactionable, and indistinguishable
    # from a producer that never set one. The cap is a display budget; it may not cost a lead its host.
    assets = []
    seen = set()
    for lead in leads:
        host = lead.get("host") or ""
        if not host or host in seen or not in_scope(host):
            continue
        seen.add(host)
        assets.append({
            "host": host,
            "source": "leads",
            "first_seen": today,
            "scope_status": "in_scope",
        })
    lead_hosts = len(seen)

    # Every distinct host in the file is COUNTED, whether or not it fits under the cap, so the
    # truncation can be reported instead of looking like the whole inventory.
    available = lead_hosts
    if asset_path:
        for line in asset_path.read_text(encoding="utf-8", errors="replace").splitlines():
            host = line.strip().split()[0] if line.strip() else ""
            if not host or host in seen:
                continue
            seen.add(host)
            available += 1
            if len(assets) >= ASSET_CAP:
                continue
            assets.append({
                "host": host,
                "source": str(asset_path.name),
                "first_seen": today,
                "scope_status": "in_scope" if in_scope(host) else "unknown",
            })

    scope = []
    if scope_file and scope_file.exists():
        scope = [line.strip() for line in scope_file.read_text(encoding="utf-8", errors="replace").splitlines()
                 if line.strip() and not line.strip().startswith("#")]

    in_scope_hosts = {a["host"] for a in assets if a["scope_status"] == "in_scope"}
    evidence = []
    scope_refused = 0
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
        # A lead may only point at a host that is in scope. When the host is refused, say so in
        # the lead's own x block: a dropped key with no marker reads as "the producer had no host",
        # and the consumer cannot tell a refusal from a gap.
        if not lead.get("host"):
            lead.pop("host", None)          # a producer that named no host has no host to keep
        elif lead["host"] not in in_scope_hosts:
            refused = lead.pop("host")
            lead["x"]["scope_host_refused"] = refused
            scope_refused += 1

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
            "x": {
                "assets_available": available,
                "assets_exported": len(assets),
                "asset_cap": ASSET_CAP,
                "assets_truncated": available > len(assets),
                "leads_scope_refused": scope_refused,
            },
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

    handoff = build(results, args.target, args.platform, args.program,
                    Path(args.scope_file) if args.scope_file else None,
                    technologies, args.run_url, args.authorized)
    validate(handoff, Path(args.scope_file) if args.scope_file else None)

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

