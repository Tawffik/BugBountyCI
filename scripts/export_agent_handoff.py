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
import inventory  # noqa: E402  (one reader for what the run discovered)
SCHEMA_VERSION = "1.1"
SEVERITIES = {"info", "low", "medium", "high", "critical"}
CONFIDENCES = {"low", "medium", "high"}
# Producers may only say these. verified_candidate and reported are set by the gate and a human.
PRODUCER_STATUSES = {"new", "investigating", "parked", "killed"}
PHASE_MAP = {"OK": "OK", "SUCCESS": "OK", "PASS": "OK", "PASSED": "OK", "EMPTY_VALID": "EMPTY_VALID",
             "PARTIAL": "PARTIAL", "ERROR": "ERROR", "FAILED": "ERROR", "FAIL": "ERROR",
             "NOT_RUN": "NOT_RUN", "SKIPPED": "NOT_RUN"}

ASSET_LIMIT = 2000
LEAD_CANDIDATES = (
    "extracted/triage/leads.jsonl",
    "triage/leads.jsonl",
    "extracted/findings.jsonl",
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


def is_takeover_lead(lead: dict) -> bool:
    """A takeover is the one class whose host is expected not to answer."""
    if str(lead.get("class") or "").lower().startswith("takeover"):
        return True
    facts = lead.get("takeover")
    return isinstance(facts, dict) and bool(facts)


def scope_hash(scope: list[str]) -> str:
    """Same rule as lifecycle/validate_handoff.py: sorted, lower-cased, de-duplicated."""
    norm = sorted({s.strip().lower() for s in scope if s.strip()})
    return hashlib.sha256("\n".join(norm).encode()).hexdigest()


def lead_id(dedupe_key: str) -> str:
    return hashlib.sha256(dedupe_key.encode()).hexdigest()[:16]


def read_triage_summary(results: Path) -> dict:
    """The lead stage's own count, carried into the handoff so a reader sees what was looked at.

    A handoff that shows only the leads says nothing about the population they were drawn from, and 0 leads from 304
    endpoints and 0 leads from 0 endpoints look identical on the page.
    """
    for rel in ("triage/triage_summary.json", "extracted/triage/triage_summary.json"):
        path = results / rel
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                return {"error": f"{rel} is not valid JSON"}
    return {}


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
        # The three facts a takeover needs travel from the triage row to the handoff. They leave the lead for
        # `x.takeover` before the schema sees it: the lead schema allows no other key.
        "takeover": row.get("takeover") if isinstance(row.get("takeover"), dict) else {},
        "dedupe_key": key,
        "evidence_sha256": str(row.get("evidence_sha256") or "").strip().lower(),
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
    takeover = sum(1 for r in refused if str(r.get("reason", "")).startswith("takeover lead cannot show"))
    changed = sum(1 for r in refused if str(r.get("reason", "")).startswith("the artefact changed"))
    parts = []
    if no_host:
        parts.append("none named a host" if no_host == total else f"{no_host} named no host")
    if out_of_scope:
        parts.append("every host was out of scope" if out_of_scope == total
                     else f"{out_of_scope} named a host outside the scope")
    if no_evidence:
        parts.append("none carried evidence" if no_evidence == total else f"{no_evidence} carried no evidence")
    if changed:
        parts.append(f"{changed} pointed at an artefact that changed after the lead was written")
    if takeover:
        parts.append(f"{takeover} takeover lead(s) could not show the record, the target and the claimability")
    if not parts:
        return f"{total} lead(s) refused: see leads-refused.jsonl"
    return f"{total} lead(s) refused: " + " and ".join(parts)


def read_phase_health_raw(results: Path) -> dict:
    """Each phase file's own status word, verbatim, so the rollup can never contradict its sources.

    2026-12-17, run 50019432970: `run_meta.json` reported a `phase_health` that disagreed with the phase files in
    five places - asn_discovery PARTIAL where the file said blocked_by_environment, tls_absorb PARTIAL where it said
    EMPTY, vulnerable_components PARTIAL where it said not_applicable, scope_use_check ERROR where the file said ok.
    Four of those five were the coarse map folding a word it did not know into PARTIAL; the fifth was a phase file
    that is not valid JSON, which the rollup got right for a reason nobody could read. `phase_health` stays the
    four-state rollup the shared schema allows, and this travels beside it in `x.phase_health_raw` so a reader can
    see which word the phase actually said. A summary that contradicts its sources is worse than no summary, because
    it is the one thing a reader trusts without opening anything.
    """
    raw = {}
    phases = results / "meta" / "phases"
    if not phases.is_dir():
        return raw
    for path in sorted(phases.glob("*.json")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            # An unreadable phase file is a broken run, not a phase that said nothing, so it must not land in the
            # same bucket as UNSTATED. It raises, and the message names the file and the errno so the log says
            # what to fix rather than leaving a reader to guess which of ninety files failed.
            raise OSError(
                f"phase file {path} could not be read: errno {exc.errno} ({exc.strerror})") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            # Not ERROR: the file could not be read at all, and those are different facts about the run.
            raw[path.stem] = f"UNPARSEABLE: {exc.msg} at line {exc.lineno}, column {exc.colno}"
            continue
        if isinstance(data, dict):
            word = str(data.get("status") or data.get("state") or data.get("verdict") or "")
            raw[path.stem] = word or "UNSTATED: the phase file carries no status, state or verdict"
        else:
            raw[path.stem] = "UNSTATED: the phase file is not an object"
    return raw


def build(results: Path, target: str, platform: str, program: str,
          scope_file: Path | None, technologies: list[dict], run_url: str,
          authorized: bool = False, refused_out: list | None = None,
          out_of_scope_out: list | None = None,
          unresolved_out: list | None = None) -> dict:
    lead_path = find_first(results, LEAD_CANDIDATES)
    raw_rows = read_jsonl(lead_path) if lead_path else []
    # Triage writes its `observed` rows into the same file as its leads. An observed row is the stage saying "I saw
    # this and I am not claiming anything about it", so exporting it as a lead inflates the one number a reader
    # trusts. Until 2026-12-16 every observed row that carried a live host and an artefact shipped as a lead.
    observed_rows = sum(1 for r in raw_rows if str(r.get("status") or "").lower() == "observed")
    leads = [normalize_lead(row, i) for i, row in enumerate(raw_rows)
             if str(row.get("status") or "").lower() != "observed"]
    deduped = {}
    for lead in leads:
        deduped.setdefault(lead["dedupe_key"], lead)
    leads = list(deduped.values())

    scope = []
    if scope_file and scope_file.exists():
        scope = [line.strip() for line in scope_file.read_text(encoding="utf-8", errors="replace").splitlines()
                 if line.strip() and not line.strip().startswith("#")]

    # The run's inventory, not the live-host list. A takeover lead points at a host that by definition does not
    # answer, so an asset list built from what answered makes exactly that class unshippable - the run reports a
    # takeover stage as green while discarding every takeover it found (owner's decision, 2026-12-16, recorded in
    # `_shared/HARNESS-BOARD.md` of Tawffik/zero-track-harness). Whether a host answered is a state on the asset;
    # scope is still decided by the programme's written scope, and an empty scope file is no scope data rather than
    # a verdict of out-of-scope.
    inv = inventory.read(results)
    has_scope = bool(scope)
    # 2026-12-17, run 50019432970: the handoff shipped 83 assets, of which 73 were raw CDN edge addresses the
    # programme's written scope does not cover, in the same file and the same row shape as the 10 hosts it did
    # authorise. A handoff is what the next lane reads before it acts, so that file is how a machine ends up
    # probing something nobody approved. Scope now decides what enters `assets.jsonl`. Everything else is kept,
    # out of the target list, in `assets-out-of-scope.txt`, whose first lines say it is not a list of targets.
    in_handoff: list = []
    out_of_scope: list = []
    unresolved: list = []
    for host in sorted(inv["hosts"]):
        row = inv["hosts"][host]
        status = asset_scope_status(host, scope_file, has_scope)
        asset = {
            "host": host,
            "source": row["sources"][0],
            "first_seen": datetime.now(timezone.utc).date().isoformat(),
            "scope_status": status,
            "x": {"state": row["state"], "inventory": row["sources"]},
        }
        if status == "out_of_scope":
            out_of_scope.append(asset)
        elif row["state"] == "endpoint":
            # 2026-12-17, run 50019432970: onlinedoctor, photo and www were counted as in-scope assets while the only
            # thing that had ever named them was a URL string inside a page. `endpoint` is the inventory's word for a
            # host the run only ever met as the host part of a URL: no subdomain file, no resolve, no probe. Counting
            # those beside a host that answered is how a surface of 7 becomes a surface of 10. They are kept, with
            # the reason, in `assets-unresolved.txt`, and a lead that names one is refused by name below.
            unresolved.append(asset)
        else:
            in_handoff.append(asset)
    assets = in_handoff[:ASSET_LIMIT]
    # Truncation is about the assets we would have shipped, not about the hosts we deliberately left out: counting
    # the excluded ones here would mark the inventory PARTIAL on every run that sees a CDN edge.
    assets_truncated = len(in_handoff) > len(assets)
    # Every host the run discovered, whatever its scope. A lead's host is checked against the inventory, and a
    # takeover lead points at a host that by definition does not answer.
    known_hosts = set(inv["hosts"])
    unresolved_hosts = {a["host"] for a in unresolved}
    if out_of_scope_out is not None:
        out_of_scope_out.extend(out_of_scope)
    if unresolved_out is not None:
        unresolved_out.extend(unresolved)
    evidence = []
    kept: list = []
    refused: list = refused_out if refused_out is not None else []
    for lead in leads:
        rel = lead.pop("_evidence_path", "")
        stated_sha = str(lead.pop("evidence_sha256", "") or "").strip().lower()
        facts = lead.pop("takeover", None)
        facts = facts if isinstance(facts, dict) else {}
        takeover = bool(facts) or str(lead.get("class") or "").lower().startswith("takeover")
        lead["evidence_ref"] = []
        # A lead only gets an evidence row when a real artifact file is hashed.
        # The old exporter hashed the reference string itself, which proves nothing.
        art = (results / rel) if rel else None
        pending = None
        if art is not None and art.is_file() and results.resolve() in art.resolve().parents:
            ev_id = f"ev-{lead['id']}"
            pending = {
                "id": ev_id,
                # A takeover has no HTTP response to point at, so its artefact is the record capture, not a reply.
                "type": "dns" if takeover else "artifact",
                "ref": str(art.resolve().relative_to(results.resolve())),
                "sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
                "status": "LEAD",
            }
            lead["evidence_ref"] = [ev_id]
        # The lead stage states the sha256 of the artefact it read. If the bytes moved since, the sentence in the lead
        # describes a file that is no longer there, and shipping it would send a hunt to check the wrong thing. A
        # lead that states no sha256 is hashed here and not judged, as before.
        if stated_sha and pending is not None and stated_sha != pending["sha256"]:
            refused.append({"stage": "handoff", "code": "evidence_changed",
                            "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": False,
                            "reason": f"the artefact changed after the lead was written: {rel}"})
            continue
        # A lead that cannot name the host it came from is not a lead: the hunt's first move on it would be to
        # rediscover which asset it meant. On 2026-12-15 this loop popped the host off every lead whose host was not in
        # the in-scope asset set and kept the lead, so the handoff carried 296 leads and not one of them named a host.
        host = str(lead.get("host") or "").strip()
        if not host:
            refused.append({"stage": "handoff", "code": "no_host",
                            "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": False, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": "no host: the lead cannot name the asset it came from"})
            continue
        # The shared validator refuses a lead whose host is not an in-scope asset by raising, and main() turns that
        # into a failed export: with no --scope-file every asset is `unknown`, so one such lead used to cost the
        # whole handoff. The rule is applied here instead, per lead, so the rest of the run still ships and the
        # refusal is named in leads-refused.jsonl.
        # A takeover lead carries the three facts a takeover needs, or it is a fingerprint and not a lead: there is no
        # status code to stand in for them. Refused by name, because "a CNAME to a dead service" and "a target nobody
        # owns" are different claims and only the second one is a takeover.
        if takeover:
            missing = [name for name, value in (("the DNS record", facts.get("record")),
                                                ("what the record points at", facts.get("points_at")),
                                                ("proof the target is claimable", facts.get("claimable")))
                       if not str(value or "").strip()]
            if missing:
                refused.append({"stage": "handoff", "code": "takeover_incomplete",
                                "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                                "had_host": True, "had_evidence": bool(lead.get("evidence_ref")),
                                "reason": "takeover lead cannot show " + " and ".join(missing)})
                continue
        # Scope before inventory, because the two refusals say different things: a host outside the programme is
        # off-limits, while a host the run never saw is merely unusable. Until 2026-12-16 the inventory check ran
        # first, so every out-of-scope lead was reported as "not an asset of this run" and the sentence a reader
        # needs - that a lead pointed outside the scope - never appeared.
        if has_scope and not host_matches_scope(host, scope_file):
            refused.append({"stage": "handoff", "code": "out_of_scope",
                            "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": f"host out of scope: {host}"})
            continue
        if host in unresolved_hosts:
            # A host the run never resolved cannot be the subject of a reproducible lead, and shipping it would put
            # it back in the asset list through the shared validator, which refuses a lead whose host is not an
            # asset of the run.
            refused.append({"stage": "handoff", "code": "unresolved_host",
                            "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": f"host never resolved: the run only ever saw it as a string in a URL: {host}"})
            continue
        if known_hosts and host not in known_hosts:
            refused.append({"stage": "handoff", "code": "not_an_asset",
                            "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": bool(lead.get("evidence_ref")),
                            "reason": (f"host is not in the subdomain inventory: {host}" if takeover
                                       else f"host is not an asset of this run: {host}")})
            continue
        # A lead with nothing to check it against is a conclusion without a proof. On 2026-12-15 all 296 leads went
        # out with `evidence_ref: []` and `evidence.json: []`, so the next stage had nothing to reproduce from.
        if not lead.get("evidence_ref"):
            refused.append({"stage": "handoff", "code": "no_evidence",
                            "dedupe_key": lead.get("dedupe_key"), "class": lead.get("class"),
                            "had_host": True, "had_evidence": False,
                            "reason": "no evidence: nothing to check the lead against"})
            continue
        # The hash goes in only for a lead that ships: evidence.json used to carry a row for every candidate the
        # gate then refused, so the bundle's evidence list named artefacts no shipped lead referred to.
        if pending is not None:
            evidence.append(pending)
        if takeover:
            lead.setdefault("x", {})["takeover"] = {k: facts[k] for k in
                                                    ("record", "points_at", "claimable", "claimable_source",
                                                     "fingerprint") if facts.get(k)}
        kept.append(lead)

    leads = kept
    triage = read_triage_summary(results)
    refused_by_reason: dict = {}
    for r in refused:
        code = r.get("code") or "other"
        refused_by_reason[code] = refused_by_reason.get(code, 0) + 1
    phase_health = read_phase_health(results)
    phase_health_raw = read_phase_health_raw(results)
    if assets_truncated:
        # A truncated inventory would refuse leads as "not an asset of this run" for a reason that is ours, not
        # theirs. The phase says so rather than letting the refusal read as a fact about the target.
        phase_health["inventory"] = "PARTIAL"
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
            "phase_health": phase_health,
            # run_meta allows no keys beyond the schema's own, so the counts travel in `x`.
            "x": {"observed_rows": observed_rows, "lead_stage": triage,
                  "assets_truncated": assets_truncated, "refused_by_reason": refused_by_reason,
                  "assets_out_of_scope": len(out_of_scope),
                  "assets_unresolved": len(unresolved),
                  "phase_health_raw": phase_health_raw},
            "run_url": run_url,
            "artifact": str(results),
        },
    }


def asset_scope_status(host: str, scope_file: Path | None, has_scope: bool) -> str:
    """`in_scope`, `out_of_scope`, or `unknown` when the run carries no scope data at all.

    An empty scope file is no scope data, not a verdict of out-of-scope, so `unknown` hosts stay in the handoff:
    dropping them would be a different bug wearing this one's clothes.
    """
    if not has_scope:
        return "unknown"
    return "in_scope" if host_matches_scope(host, scope_file) else "out_of_scope"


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


def no_authorised_asset(handoff: dict, out_of_scope: list) -> bool:
    """True when the run saw hosts and every one of them was outside the programme's written scope.

    Owner's decision, 2026-12-17: refuse rather than ship an empty asset list. Downstream, an empty
    `assets.jsonl` does not read as a refusal, it reads as "nothing to do", and something will treat that as a
    finished run. A refusal with a named cause is a fact; an empty file is a shrug.
    """
    return bool(out_of_scope) and not handoff["assets"]


def scope_verdict_block(verdict: str, reason: str, program: str, target: str) -> dict:
    """What this run was authorised by, as a file a consumer can read.

    Added 2026-12-16 after run 49734662723: the scope step refused, every recon stage was skipped, and the export
    steps still wrote a report, a triage and a handoff naming the target - `assets=0 leads=0 refused=0` - so the next
    lane to open `agent-handoff/<target>` read a handoff rather than a refusal. The job log said BROKEN; the artifact
    said nothing. This file is the artifact saying it.
    """
    v = (verdict or "unknown").strip().lower()
    return {
        "verdict": v,
        "reason": (reason or "").strip(),
        "programme": (program or "").strip(),
        "target": (target or "").strip(),
        "authorised": v == "ok",
        "written_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": ("This run may not be read as work done: the scope step did not pass, so no request was made."
                 if v != "ok" else
                 "The scope step passed; this file records what the run was authorised by."),
    }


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
    parser.add_argument("--scope-verdict", default="unknown", choices=["ok", "refused", "unknown"],
                        help="what the scope step found. Anything but ok refuses to write a handoff: a run that was "
                             "refused must not leave an artifact a lane can mistake for work done.")
    parser.add_argument("--scope-reason", default="", help="the sentence the scope step printed, kept verbatim")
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
    out_of_scope: list = []
    unresolved: list = []
    handoff = build(results, args.target, args.platform, args.program,
                    Path(args.scope_file) if args.scope_file else None,
                    technologies, args.run_url, args.authorized, refused_out=refused,
                    out_of_scope_out=out_of_scope, unresolved_out=unresolved)
    if no_authorised_asset(handoff, out_of_scope):
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        reason = ("the inventory resolved only hosts the programme's written scope does not cover, "
                  "so there is no authorised asset to hand off")
        # The refusal leaves a file, because the next lane opens the directory and not the job log. It is not a
        # handoff: no assets, no leads, no handoff.json.
        (out / "REFUSED.md").write_text(
            "# No handoff: nothing in scope to hand off\n\n"
            f"Target: `{args.target}`\n\n"
            f"Reason: {reason}.\n\n"
            f"{len(out_of_scope)} host(s) were seen and every one of them is outside the programme's written "
            "scope. Nothing in this directory is work done on the target, and an empty asset list here is a "
            "refusal rather than an empty run.\n",
            encoding="utf-8")
        print(f"handoff refused: {reason}", file=sys.stderr)
        return 2
    validate(handoff, Path(args.scope_file) if args.scope_file else None)

    triage = handoff["run_meta"]["x"].get("lead_stage") or {}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # The verdict goes down before anything else, and a refused scope stops the handoff here rather than shipping one
    # with zero assets under the target's name.
    verdict = scope_verdict_block(args.scope_verdict, args.scope_reason, args.program, args.target)
    (out / "scope-verdict.json").write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
    if not verdict["authorised"]:
        (out / "REFUSED.md").write_text(
            "# No handoff: this run was not authorised\n\n"
            f"Target: `{args.target}`\n\nVerdict: **{verdict['verdict']}**\n\n"
            f"Reason: {verdict['reason'] or '(the scope step did not pass and printed no sentence)'}\n\n"
            "Nothing in this directory is work done on the target. The pipeline refused before any request, and a "
            "handoff here would be read by the next lane as a result.\n",
            encoding="utf-8")
        print(f"handoff refused: scope verdict is {verdict['verdict']} - wrote scope-verdict.json and REFUSED.md, "
              f"no handoff, no assets, no leads")
        return 1
    (out / "handoff.json").write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")
    (out / "target_profile.json").write_text(json.dumps(handoff["target_profile"], indent=2) + "\n", encoding="utf-8")
    (out / "run_meta.json").write_text(json.dumps(handoff["run_meta"], indent=2) + "\n", encoding="utf-8")
    (out / "evidence.json").write_text(json.dumps(handoff["evidence"], indent=2) + "\n", encoding="utf-8")
    (out / "assets.jsonl").write_text("".join(json.dumps(a) + "\n" for a in handoff["assets"]), encoding="utf-8")
    if out_of_scope:
        # A separate file, not a flag on a row: a consumer that globs *.jsonl must not pick these up at all, and a
        # human opening it reads the first line before the first host.
        (out / "assets-out-of-scope.txt").write_text(
            "# NOT TARGETS: hosts this run saw that the programme's written scope does not cover.\n"
            "# They are kept out of assets.jsonl on purpose and are not part of this run's surface.\n"
            "# Do not probe them, do not pass them to a scanner, and do not count them as assets.\n"
            f"# {len(out_of_scope)} host(s). The count also travels in run_meta.json x.assets_out_of_scope.\n"
            + "".join(f"{a['host']}\n" for a in out_of_scope),
            encoding="utf-8")
    if unresolved:
        (out / "assets-unresolved.txt").write_text(
            "# NOT ASSETS: hosts this run only ever saw as a string inside a URL.\n"
            "# No subdomain file named them, nothing resolved them, and no probe touched them. They are not\n"
            "# part of this run's surface, and a lead that names one is refused in leads-refused.jsonl as\n"
            "# unresolved_host. Kept here so the inventory stays auditable without inflating the asset count.\n"
            f"# {len(unresolved)} host(s). The count also travels in run_meta.json x.assets_unresolved.\n"
            + "".join(f"{a['host']}\n" for a in unresolved),
            encoding="utf-8")
    (out / "leads.jsonl").write_text("".join(json.dumps(l) + "\n" for l in handoff["leads"]), encoding="utf-8")
    if refused:
        (out / "leads-refused.jsonl").write_text("".join(json.dumps(r) + "\n" for r in refused), encoding="utf-8")
    (out / "README.md").write_text(
        f"# Agent handoff — {args.target}\n\n"
        f"- producer: BugBountyCI\n- run: {results.name}\n"
        f"- assets: {len(handoff['assets'])}\n- leads: {len(handoff['leads'])}\n"
        f"- evidence: {len(handoff['evidence'])}\n"
        + (f"- hosts seen and kept out of the asset list (out of scope, not targets): {len(out_of_scope)}, "
           f"in `assets-out-of-scope.txt`\n" if out_of_scope else "")
        + (f"- hosts seen only as a URL string and never resolved, not counted as assets: {len(unresolved)}, "
           f"in `assets-unresolved.txt`\n" if unresolved else "")
        + f"- observed rows (recorded, not claimed): {handoff['run_meta']['x']['observed_rows']}\n"
        + (f"- considered by the lead stage: {triage.get('considered')} "
           f"(leads {triage.get('leads')}, refused {triage.get('refused')})\n"
           if triage.get("considered") is not None else "")
        + (f"- refused before it reached the handoff, by reason: "
           f"{json.dumps(triage.get('refused_by_reason') or {}, sort_keys=True)}\n"
           if triage.get("refused_by_reason") else "")
        + (f"- {refusal_summary(refused)}\n" if refused else "")
        + "\n"
        "Consume with `bughunter/tools/handoff_ingest.py` in Agentic-Bug-Hunter.\n",
        encoding="utf-8",
    )
    print(f"[+] handoff: {out} (assets={len(handoff['assets'])}, leads={len(handoff['leads'])}, "
          f"refused={len(refused)}, observed_rows={handoff['run_meta']['x']['observed_rows']}, "
          f"out_of_scope_excluded={len(out_of_scope)}, unresolved_excluded={len(unresolved)})")
    if refused:
        print(f"[!] {refusal_summary(refused)} - a lead the hunt cannot reproduce is not shipped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

