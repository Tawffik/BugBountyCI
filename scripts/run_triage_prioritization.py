#!/usr/bin/env python3
"""The lead stage: from an inventory to a handoff a lane can act on.

Contract (Notion Fix Control Center P0, extended 2026-12-16):

  - Nothing here is CONFIRMED. A lead is a lead; confirmed is reserved for a human.
  - One ledger. Every item the stage looked at ends in exactly one place: a lead in `triage/leads.jsonl`, or a
    refusal in `triage/leads-refused.jsonl` that names the reason. A count with no reason is a defect.
  - A lead carries the four facts the next lane needs to start without guessing: the host it is about, the artefact
    it came from, the line inside that artefact, and the sha256 of the artefact's bytes. It also carries a sentence
    saying why it is a lead and not a finding, and the next action.
  - `observed` is not a lead. An observation asserts nothing checkable, so it is refused by name
    (`observed_only`) and kept with its line, not shipped as if it were work.
  - A cap is not a silence. A source read only to its first N lines records the N it did not read, by name.
  - A source that was not there is recorded as absent. `nothing looked at` and `nothing found` are different
    numbers and only one of them is a result.

Why the inventory is in the ledger. On 2026-12-15 run 49645843257 produced 304 endpoints and 0 leads. The zero was
true and meaningless: the stage never ran, and if it had run it never looked at the endpoint inventory at all. An
endpoint is not a lead - nothing has been reported about it yet - but the stage has to say that about each one,
by name, or the next reader cannot tell an inventory from an empty target.

    python3 scripts/run_triage_prioritization.py --results-dir results/<run>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, List, Optional, Tuple

import inventory

SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}

# Cloudflare / common edge anycast - not an origin
EDGE_IP_RE = re.compile(
    r"\b(?:"
    r"104\.1[6-9]\.\d+\.\d+|104\.2[0-7]\.\d+\.\d+|"  # CF
    r"172\.6[4-9]\.\d+\.\d+|172\.7[0-1]\.\d+\.\d+|"
    r"13\.\d+\.\d+\.\d+|3\.\d+\.\d+\.\d+"  # common AWS edge-ish noise for Host probes
    r")\b"
)

HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)
URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.I)

# A token that looks like a hostname but is a file: `/db/backup.zip` is not a host called backup.zip.
FILE_EXT = {
    "zip", "tar", "gz", "tgz", "bz2", "7z", "rar", "txt", "json", "jsonl", "js", "mjs", "map", "php", "html",
    "htm", "bak", "sql", "env", "log", "xml", "yml", "yaml", "pdf", "png", "jpg", "jpeg", "gif", "svg", "csv",
    "md", "py", "sh", "conf", "ini", "old", "swp", "db", "sqlite", "asp", "aspx", "jsp", "lock", "gz2",
}


class Rule:
    """One source file, and what a line in it is worth.

    `bucket` is the ceiling a line from this source can reach: `lead` and `validation_required` ship, `observed`
    never does. `variant` lets one file carry two classes, and returns None for a line that is noise even for that
    file - a refusal the stage names rather than a line it drops.
    """

    def __init__(self, source: str, klass: str, severity: str, bucket: str, why: str,
                 next_action: str = "verify scope and reproduce", cap: Optional[int] = None,
                 variant: Optional[Callable[[str], Optional[Tuple[str, str, str]]]] = None,
                 next_action_of: Optional[Callable[[str], str]] = None):
        self.source = source
        self.klass = klass
        self.severity = severity
        self.bucket = bucket
        self.why = why
        self.next_action = next_action
        self.cap = cap
        self.variant = variant
        # One source can carry several classes, and a class that cannot say what would kill it is not a lead.
        self.next_action_of = next_action_of


def _path_bypass(line: str):
    if line.startswith("[PATH-BYPASS]"):
        return ("WAF Path Signal", "medium", "lead")
    return ("WAF Path Note", "info", "observed")


def _origin_bypass(line: str):
    if "CONFIRMED" in line or line.startswith("[ORIGIN-BYPASS"):
        if EDGE_IP_RE.search(line) or "redirect-only" in line:
            return ("Origin IP Edge/Redirect", "info", "observed")
        return ("Origin IP Signal", "medium", "lead")
    return ("Origin IP Note", "info", "observed")


def _nikto_line(line: str):
    """A nikto finding line, as the nikto step writes it: `[https://host] + GET /path: what it saw`.

    Every line this source has produced so far is an opinion about a header or a banner, so the whole source is
    `observed`: it asserts nothing checkable and ships nothing. It is a rule rather than a silence because 8 lines
    naming 4 hosts sat in `nuclei/nikto_findings.txt` of run 49923903214 and the ledger said nothing about them - a
    reader could not tell a source nobody read from a source that found nothing. If nikto ever reports a path that
    answered with content, that line needs a variant of its own; it does not get to ride in on this one.
    """
    if not line.strip():
        return None
    return ("Nikto Observation", "info", "observed")


def _engine_signal(line: str):
    """A detection-engine evidence line, judged on the two responses it carries rather than on its label.

    On run 49923903214 the engine called 2 access-control items and 29 ssrf items a LEAD. The two access-control
    leads compared a 400 against a 403 - two rejections, which is a difference between two refusals and not a
    bypass. The 29 ssrf leads carried "unstable across replay - NOT promoted" in their own reason. A label is not
    evidence, so the class is decided from the statuses and the replay result.
    """
    try:
        row = json.loads(line)
    except ValueError:
        return None
    klass = (row.get("class") or "").lower()
    engine_class = (row.get("engine_classification") or "").upper()
    base = row.get("baseline_status")
    mut = row.get("mutation_status")
    if engine_class == "NOISE":
        return ("Engine Noise", "info", "observed")
    if klass == "access control":
        try:
            both_rejections = int(base) >= 400 and int(mut) >= 400
        except (TypeError, ValueError):
            both_rejections = False
        if both_rejections:
            return ("Access Control Rejection", "info", "observed")
        return ("Access Control Bypass Candidate", "medium", "validation_required")
    if klass == "ssrf":
        # A 429 in either answer is a rate limit, not a fetch: the difference is how fast we asked, and 25 of the 29
        # ssrf leads on run 49923903214 were a 403 compared against a 429.
        if 429 in (base, mut):
            return ("SSRF Rate-Limit Artifact", "info", "observed")
        # `stable: null` is not "stable": it is "the replay never measured it", which is the state 25 of the 29 ssrf
        # leads were in on run 49923903214 while their own reason said they had not been promoted.
        if row.get("stable") is False:
            return ("SSRF Differential Unstable", "info", "observed")
        if row.get("stable") is not True:
            return ("SSRF Differential Unmeasured", "info", "observed")
        return ("SSRF Candidate", "medium", "validation_required")
    return ("Engine Signal", "info", "observed")


def _engine_next_action(line: str) -> str:
    """What would kill this candidate. A class that cannot say is not ready to be a lead."""
    try:
        row = json.loads(line)
    except ValueError:
        return "verify scope and reproduce"
    klass = (row.get("class") or "").lower()
    if klass == "ssrf":
        return ("send the same request with a benign payload and with a payload pointing at a listener you control; "
                "the candidate dies unless the listener receives the request and the benign payload produces no "
                "difference - a response difference alone is not proof the server fetched anything")
    if klass == "access control":
        return ("replay the unmutated and the mutated request three times each, then repeat with a second identity "
                "that does not own the object; the candidate dies if the mutated path answers the same for both "
                "identities, or if the only difference is between two rejections")
    return "verify scope and reproduce"


RULES: List[Rule] = [
    Rule("info_disclosure/git_exposure.txt", "Git Exposure", "high", "validation_required",
         "A path that only a git repository serves answered. That says the path is reachable; it does not say "
         "history is readable.",
         "fetch the path and record status, length and the first 200 bytes"),
    Rule("info_disclosure/backup_files.txt", "Backup File", "medium", "validation_required",
         "A backup-shaped path answered. Whether it holds the application's data is unproven until its bytes are "
         "read, and reading them is a scope question of its own.",
         "fetch the path and record content-type and length before reading any of it"),
    Rule("info_disclosure/config_files.txt", "Config Exposure", "high", "validation_required",
         "A configuration-shaped path answered. A configuration file is not a finding until a secret or a "
         "connection string in it is shown to be live.",
         "fetch the path and record whether the body carries a key, a host or a credential"),
    Rule("info_disclosure/dir_listing.txt", "Directory Listing", "medium", "validation_required",
         "A directory listing answered. A listing is an index, not a disclosure; what is in it decides.",
         "record the first level of names only, then decide whether any of them is not public by design"),
    Rule("info_disclosure/error_disclosure.txt", "Error Disclosure", "medium", "validation_required",
         "An error page answered with more than a status. A stack trace is information about the build; it is a "
         "finding only when it names a path, a version or a secret that is not public.",
         "record the error body and the request that produced it"),
    Rule("source_maps/found.txt", "Source Map", "info", "observed",
         "A source map exists. That is information about how the bundle was built, not a defect."),
    Rule("source_maps/endpoints.txt", "Source Map Endpoint", "info", "observed",
         "An endpoint named inside a source map. It is a place to look, not something that was seen answering.",
         cap=50),
    Rule("waf_bypass/bypass_results.txt", "WAF Header Signal", "medium", "lead",
         "A response changed when a header changed. That is a differential, not a bypass: the same request has to "
         "be repeated before the difference can be attributed to the header.",
         "repeat the same request with and without the header, three times, and record status and body"),
    Rule("waf_bypass/path_bypass.txt", "WAF Path Note", "info", "observed",
         "A path answered where the WAF blocked others.", variant=_path_bypass),
    Rule("waf_bypass/ip_spoof_bypass.txt", "WAF IP-Spoof Signal", "medium", "lead",
         "A spoofed source header changed the response. Whether the origin trusted it is unproven.",
         "send the same request from two source addresses and compare the answers"),
    Rule("waf_bypass/origin_bypass.txt", "Origin IP Note", "info", "observed",
         "An address answered as the target outside its edge.", variant=_origin_bypass),
    Rule("waf_bypass/waf_fingerprint.txt", "WAF Fingerprint", "info", "observed",
         "A WAF was identified. Its presence is a fact about the edge, not a vulnerability."),
    Rule("cors/vulnerable.txt", "CORS Signal", "medium", "lead",
         "A response reflected an origin in Access-Control-Allow-Origin. Whether credentials are allowed and "
         "whether the data behind it is sensitive are both unproven.",
         "send a request with an attacker Origin and read Access-Control-Allow-Credentials and the body"),
    Rule("js/secrets_high.txt", "Secret Candidate", "high", "validation_required",
         "A secret-shaped string was found in client code. Whether it is live, and what it grants, is unproven.",
         "identify the issuing service from the string's shape and make one read-only call with it",
         cap=40),
    Rule("nuclei/nikto_findings.txt", "Nikto Observation", "info", "observed",
         "A scanner's sentence about a header or a banner. It names no request that fails and no data that leaked, "
         "so it is a fact about the edge and not work for a lane.", variant=_nikto_line),
    Rule("detection/engine_signals.jsonl", "Engine Signal", "info", "observed",
         "A detection engine's differential. Whether it is a finding depends on the two responses and on whether it "
         "survived replay, both of which the line carries.", variant=_engine_signal,
         next_action_of=_engine_next_action),
]


def _url_hosts(text: str) -> List[str]:
    out = []
    for m in URL_RE.finditer(text or ""):
        host = inventory.host_of_url(m.group(0))
        if host:
            out.append(host)
    return out


def _line_hosts(text: str) -> List[str]:
    out = []
    for m in HOST_RE.finditer(text or ""):
        cand = m.group(1).lower().strip(".")
        if "." in cand and not cand.replace(".", "").isdigit():
            out.append(cand)
    return out


def resolve_host(line: str, known: set) -> Tuple[str, str]:
    """The host this line is about, and how it was decided.

    A host the run discovered wins wherever it appears in the line, because the line is about that host and the
    other names in it (an attacker origin, a provider's page) are context. Failing that, the first URL's host; then
    the first token that cannot be a filename. An empty result is a refusal, not a lead with a blank field.
    """
    urls = _url_hosts(line)
    tokens = _line_hosts(line)
    for host in urls + tokens:
        if host in known:
            return host, "inventory"
    if urls:
        return urls[0], "url"
    for cand in tokens:
        if cand.rsplit(".", 1)[-1] not in FILE_EXT:
            return cand, "line"
    return "", ""


def _sha256_of(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _read_source(rd: Path, rel: str) -> List[Tuple[int, str]]:
    p = rd / rel
    if not p.is_file():
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [(i, raw.strip()) for i, raw in enumerate(text.splitlines(), start=1) if raw.strip()]


def build(rd: Path) -> dict[str, Any]:
    rd = Path(rd)
    inv = inventory.read(rd)
    known = set(inv["hosts"])

    leads: List[dict] = []
    refused: List[dict] = []
    findings: List[dict] = []
    seen: set = set()
    capped: dict = {}
    absent: List[str] = []
    # An empty file and a missing file are two different facts. `_read_source` returns no lines for both, and until
    # 2026-12-16 this loop recorded both as `absent` - so run 49736963090, whose information-disclosure and source-map
    # stages ran and wrote their files with nothing in them, reported `sources_present: 0` and read as a run that never
    # looked. The stage's own docstring says those are different numbers and only one of them is a result.
    empty_sources: List[str] = []
    reasons: dict = {}

    def refuse(code: str, reason: str, **extra) -> None:
        row = {"stage": "triage", "outcome": "refused", "reason_code": code, "reason": reason}
        row.update(extra)
        refused.append(row)
        reasons[code] = reasons.get(code, 0) + 1

    signal_text: List[str] = []

    for rule in RULES:
        lines = _read_source(rd, rule.source)
        if not lines:
            if (rd / rule.source).is_file():
                empty_sources.append(rule.source)   # the stage ran and held nothing
            else:
                absent.append(rule.source)          # nothing wrote it
            continue
        for i, (line_no, text) in enumerate(lines, start=1):
            if rule.cap is not None and i > rule.cap:
                capped[rule.source] = capped.get(rule.source, 0) + 1
                continue
            klass, sev, bucket = rule.klass, rule.severity, rule.bucket
            if rule.variant is not None:
                got = rule.variant(text)
                if got is None:
                    refuse("noise", f"a line this source carries but that asserts nothing: {rule.source}",
                           source=rule.source, line_no=line_no, line=text[:400])
                    continue
                klass, sev, bucket = got
            dedupe = hashlib.sha256(f"{klass}|{sev}|{text}".encode("utf-8", errors="ignore")).hexdigest()[:16]
            if dedupe in seen:
                refuse("duplicate", "the same class, severity and line was already in the ledger",
                       source=rule.source, line_no=line_no, line=text[:400], dedupe_key=dedupe)
                continue
            seen.add(dedupe)
            signal_text.append(text)
            host, how = resolve_host(text, known)
            base = {"source": rule.source, "line_no": line_no, "line": text[:400], "dedupe_key": dedupe,
                    "class": klass, "host": host}
            if bucket == "observed":
                refuse("observed_only", f"seen, and it asserts nothing checkable: {rule.why}", **base)
                continue
            if not host:
                refuse("no_host", "the line names no host, so a hunt's first move would be to rediscover which "
                                  "asset it meant", **base)
                continue
            sha = _sha256_of(rd / rule.source)
            if not sha:
                refuse("evidence_unreadable", "the artefact could not be read, so nothing can be checked against it",
                       **base)
                continue
            row = {
                "id": dedupe,
                "source": (klass.split()[0].lower() if klass else "unknown"),
                "type": klass,
                "class": klass,
                "title": f"{klass} on {host}",
                "severity": sev,
                "bucket": bucket,
                "status": "lead" if bucket == "lead" else "validation_required",
                "confidence": "low" if bucket == "observed" else "medium",
                "host": host,
                "host_source": how,
                "evidence_path": rule.source,
                "_evidence_path": rule.source,
                "evidence_line": line_no,
                "evidence_sha256": sha,
                "evidence": text[:2000],
                "why": rule.why,
                "next_action": (rule.next_action_of(text) if rule.next_action_of else rule.next_action),
                "dedupe_key": dedupe,
                "never_auto_confirmed": True,
            }
            if bucket == "validation_required":
                findings.append(row)
            leads.append(row)

    # Takeover: a fingerprint is not a takeover. The three facts - the record, what it points at, and proof the
    # target is claimable - are decided by build_takeover_leads, which also writes its own refusal file; here the
    # candidates that carry all three become leads and the rest are refused by name with the fact they are missing.
    # A subzy line on its own is a service's unclaimed-page signature, and a CNAME to a dead service is a
    # fingerprint; only the third fact makes it a claim about something nobody owns.
    tk_note = ""
    try:
        from build_takeover_leads import build as _build_takeover_leads
        tk = _build_takeover_leads(rd)
    except Exception as exc:  # noqa: BLE001 - a broken helper must not take the other leads with it
        tk = {"leads": [], "refused": [], "candidates": 0}
        tk_note = f"takeover facts unavailable: {exc}"
        print(f"takeover facts unavailable: {exc}", file=sys.stderr)
    takeover_src = "targeted/takeover_leads.jsonl"
    takeover_sha = _sha256_of(rd / takeover_src)
    for cand in tk.get("leads") or []:
        text = str(cand.get("line") or "")
        dedupe = hashlib.sha256(f"Takeover Fingerprint|high|{text}".encode("utf-8", errors="ignore")).hexdigest()[:16]
        if dedupe in seen:
            refuse("duplicate", "the same class, severity and line was already in the ledger",
                   source=cand.get("source") or takeover_src, host=cand.get("host", ""), line=text[:400],
                   dedupe_key=dedupe)
            continue
        seen.add(dedupe)
        host = str(cand.get("host") or "")
        if not host:
            refuse("no_host", "the candidate names no host",
                   source=cand.get("source") or takeover_src, line=text[:400])
            continue
        if not takeover_sha:
            refuse("evidence_unreadable", "the takeover facts file could not be read",
                   source=takeover_src, host=host, line=text[:400])
            continue
        leads.append({
            "id": dedupe,
            "source": "takeover",
            "type": "Takeover Fingerprint",
            "class": "Takeover Fingerprint",
            "title": f"Takeover Fingerprint on {host}",
            "severity": "high",
            "bucket": "lead",
            "status": "lead",
            "confidence": "medium",
            "host": host,
            "host_source": "takeover inventory",
            "evidence_path": takeover_src,
            "_evidence_path": takeover_src,
            "evidence_line": 1,
            "evidence_sha256": takeover_sha,
            "evidence": text[:2000],
            "takeover": cand.get("takeover") or {},
            "why": ("A fingerprint tool saw a provider's unclaimed-page signature, the record it points at was "
                    "captured, and that target was shown claimable. Nothing here proves the claim would succeed."),
            "next_action": ("confirm the pointed-at target still serves the unclaimed page, then record the three "
                            "facts; do not attempt a claim"),
            "dedupe_key": dedupe,
            "never_auto_confirmed": True,
        })
    for cand in tk.get("refused") or []:
        refuse("takeover_incomplete", str(cand.get("reason") or "takeover fingerprint without its facts"),
               source=cand.get("source") or "targeted/subzy_takeover.txt", host=cand.get("host", ""),
               line=str(cand.get("line") or "")[:400], missing=cand.get("missing") or [],
               klass="Takeover Fingerprint (incomplete)")

    # The inventory: an endpoint is not a lead until a tool reports something on it. Every one of them is answered
    # here, by name, because 304 endpoints and 0 leads is not a fact about the target until the stage says so.
    considered_endpoints = len(inv["endpoints"])
    joined = "\n".join(signal_text)
    for ep in inv["endpoints"]:
        if ep["endpoint"] and ep["endpoint"] in joined:
            continue  # already carried by a signal line above; the lead is the entry
        refuse("no_signal", "an endpoint is not a lead until a tool reports something on it; the hunting queue "
                            "carries it as a place to test, not as something that was seen",
               source=ep["source"] or "inventory", endpoint=ep["endpoint"], host=ep["host"],
               takes=ep["takes"], returns=ep["returns"])

    for source, n in capped.items():
        refuse("capped", f"{n} line(s) past the per-source cap were not read this run", source=source, count=n)

    leads.sort(key=lambda r: (-SEV_RANK.get(r["severity"], 0), r["class"], r["host"]))
    findings.sort(key=lambda r: (-SEV_RANK.get(r["severity"], 0), r["class"], r["host"]))

    triage_dir = rd / "triage"
    triage_dir.mkdir(parents=True, exist_ok=True)
    (triage_dir / "leads.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in leads), encoding="utf-8")
    (triage_dir / "leads-refused.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in refused), encoding="utf-8")
    (triage_dir / "findings.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in findings), encoding="utf-8")

    considered = len(leads) + len(refused)
    summary = {
        "schema": "bugbci.lead_stage.v2",
        "auto_confirmed": 0,
        "considered": considered,
        "leads": len(leads),
        "validation_required": len(findings),
        "observed": 0,
        "refused": len(refused),
        "refused_by_reason": dict(sorted(reasons.items())),
        "populations": {
            "signal_lines": sum(1 for _ in signal_text),
            "endpoints": considered_endpoints,
            # Present means the file was there to read, whether or not it held anything.
            "sources_present": len({r.source for r in RULES} - set(absent)),
            "sources_empty": len(empty_sources),
            "takeover_candidates": tk.get("candidates", 0),
        },
        "capped": capped,
        "takeover_note": tk_note,
        "sources_absent": absent,
        "sources_empty": empty_sources,
        "inventory": {"hosts": len(inv["hosts"]), "endpoints": considered_endpoints,
                      "files": inv["files"], "absent": inv["absent"]},
        "note": "CONFIRMED is reserved for human verification - not emitted by this script",
    }
    (triage_dir / "triage_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    (triage_dir / "triage.md").write_text(_operator_md(summary) + "\n", encoding="utf-8")
    (triage_dir / "LEADS.md").write_text(_leads_md(summary, leads, refused, absent) + "\n", encoding="utf-8")
    return summary


def _operator_md(summary: dict) -> str:
    return "\n".join([
        "# Triage - automated prioritization",
        "",
        "**Contract:** nothing here is CONFIRMED. The auto path never sets `status=confirmed`.",
        "",
        f"- considered: **{summary['considered']}**",
        f"- leads: **{summary['leads']}** ({summary['validation_required']} of them need body proof)",
        f"- refused, by name: **{summary['refused']}** "
        + ("(" + ", ".join(f"{k}={v}" for k, v in summary["refused_by_reason"].items()) + ")" if summary["refused_by_reason"] else ""),
        f"- auto confirmed: **0**",
        "",
        "Read `triage/LEADS.md` for the leads themselves; `triage/leads-refused.jsonl` for the ledger.",
        "",
    ])


def _leads_md(summary: dict, leads: List[dict], refused: List[dict], absent: List[str]) -> str:
    out = [
        "# Leads",
        "",
        f"`{summary['considered']}` items were looked at. `{summary['leads']}` are leads; `{summary['refused']}` are "
        "refused, each with its reason in `leads-refused.jsonl`. Nothing here is confirmed.",
        "",
    ]
    if not leads:
        out += ["**No lead.** That is a result about this run only because the ledger beside it says what was "
                "looked at and why each item was refused. Read the refusal table before reading this as a quiet "
                "target.", ""]
    for i, lead in enumerate(leads, start=1):
        out += [
            f"## {i}. {lead['class']} - `{lead['host']}` ({lead['severity']})",
            "",
            f"- **What was seen:** `{lead['evidence'].strip()[:400]}`",
            f"- **Where:** `{lead['evidence_path']}` line {lead['evidence_line']}, sha256 `{lead['evidence_sha256']}`",
            f"- **Host named from:** {lead['host_source']}",
            f"- **Why it is a lead and not a finding:** {lead['why']}",
            f"- **Next action:** {lead['next_action']}",
            "",
        ]
    if summary["refused_by_reason"]:
        out += ["## Refused, by reason", "", "| reason | count | what it means |", "|---|---|---|"]
        meaning = {
            "no_signal": "an endpoint the run inventoried, with nothing reported on it yet",
            "observed_only": "seen, and it asserts nothing checkable",
            "duplicate": "the same class, severity and line, already in the ledger",
            "no_host": "the line names no host, so it cannot be worked",
            "capped": "past the per-source cap, not read this run",
            "noise": "a line this source carries that asserts nothing",
            "evidence_unreadable": "the artefact could not be read",
            "takeover_incomplete": "a takeover fingerprint missing one of its three facts; the missing one is "
                                   "named in the row",
        }
        for code, n in summary["refused_by_reason"].items():
            out.append(f"| `{code}` | {n} | {meaning.get(code, '')} |")
        out.append("")
    if absent or summary["capped"]:
        out += ["## What was not looked at", ""]
        for source in absent:
            out.append(f"- `{source}` - not present in this run, so nothing in it was read")
        for source, n in summary["capped"].items():
            out.append(f"- `{source}` - the first {n} line(s) past the cap were not read")
        out.append("")
    out += [
        "## How to check this page",
        "",
        "```",
        "python3 scripts/run_triage_prioritization.py --results-dir <the run's results directory>",
        "```",
        "",
        "It is the same command that wrote the page, and it reads only the run's own files.",
    ]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    summary = build(rd)
    print(
        f"✅ Triage: auto_confirmed={summary['auto_confirmed']} "
        f"validation_required={summary['validation_required']} "
        f"leads={summary['leads']} observed={summary['observed']} "
        f"-> triage/ (never auto CONFIRMED)"
    )
    print(f"   considered={summary['considered']} leads={summary['leads']} refused={summary['refused']} "
          f"by_reason={json.dumps(summary['refused_by_reason'], sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
