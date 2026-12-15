#!/usr/bin/env python3
"""A takeover lead carries three facts, not a status code.

A takeover is the one class where the absence of an answer is the finding: a record that dangles at a service
nobody has claimed answers nothing, and that nothing is exactly what makes it claimable. Two consequences, both
decided by the owner on 2026-12-16 and recorded on `_shared/HARNESS-BOARD.md`:

  * a takeover lead is admitted on the **subdomain inventory**, not on the live-host list. The live list is built
    from hosts that answered, so requiring it discards every takeover - the class whose signal is non-liveness -
    and a run that measured takeovers then reports a takeover stage as green.
  * the evidence is not a status code, because there is none. It is three facts:

        record     the DNS record that dangles,   e.g. CNAME a.example.com -> b.github.io
        points_at  the target of that record,     b.github.io, the thing that would be claimed
        claimable  why that target is unclaimed,  with the source that says so

A CNAME to a dead service is a fingerprint. It is a takeover when the target can be shown claimable, so a
candidate that cannot show all three is refused **by name** and never shipped as a lead.

Nothing in this harness measures claimability yet. That is why the refusal matters: it turns "0 takeover leads"
into "N fingerprints, all refused for this named reason", which is a different and better statement than the
silent zero this path produced before, when a fingerprint never became a lead at all.

Inputs, all optional and all under the run's results directory:

  targeted/subzy_takeover.txt        subzy's VULNERABLE lines: host + service fingerprint
  nuclei/takeover.jsonl              nuclei takeover rows; sometimes carry the CNAME in extracted-results
  targeted/takeover_dns.txt          a capture of the records, `host [ target ]` per line (dnsx -resp shape)
  targeted/takeover_claimable.jsonl  one row per host: {host, reason, source, observed_at}

Outputs, written under the same directory:

  targeted/takeover_leads.jsonl      candidates that carry all three facts
  targeted/takeover_refused.jsonl    candidates that do not, each with the fact it is missing
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

SUBZY_FILE = "targeted/subzy_takeover.txt"
NUCLEI_FILES = ("nuclei/takeover.jsonl", "nuclei/takeover.txt")
DNS_FILE = "targeted/takeover_dns.txt"
CLAIMABLE_FILE = "targeted/takeover_claimable.jsonl"
LEADS_OUT = "targeted/takeover_leads.jsonl"
REFUSED_OUT = "targeted/takeover_refused.jsonl"

# subzy prints one line per vulnerable host: `[ VULNERABLE ] - host  [ Service Name ]`
SUBZY_RE = re.compile(r"\[\s*VULNERABLE\s*\]\s*-?\s*(?P<host>\S+)\s*(?:\[\s*(?P<service>[^\]]+?)\s*\])?", re.I)
# dnsx -resp prints `name [ target ]`; a plain `name CNAME target` is accepted too.
DNS_LINE_RE = re.compile(r"^(?P<host>[A-Za-z0-9_.*-]+)\s*(?:\[\s*(?P<t1>[^\]]+?)\s*\]|\s+(?:CNAME\s+)?(?P<t2>[A-Za-z0-9_.-]+))?\s*$")
HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)


def _read_lines(rd: Path, rel: str) -> list[str]:
    p = rd / rel
    if not p.is_file():
        return []
    return [l.strip() for l in p.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]


def _host_of(text: str) -> str:
    for m in HOST_RE.finditer(text or ""):
        cand = m.group(1).lower().strip(".")
        if "." in cand and not cand.replace(".", "").isdigit():
            return cand
    return ""


def parse_dns_capture(rd: Path) -> dict[str, dict]:
    """`host [ target ]` lines -> {host: {record, points_at, source}}."""
    out: dict[str, dict] = {}
    for line in _read_lines(rd, DNS_FILE):
        m = DNS_LINE_RE.match(line)
        if not m:
            continue
        host = m.group("host").lower().strip(".")
        target = (m.group("t1") or m.group("t2") or "").strip().strip(".")
        if not host or not target:
            continue
        out[host] = {"record": f"CNAME {host} -> {target}", "points_at": target.lower(),
                     "source": DNS_FILE}
    return out


def dnsx_capture(host: str, timeout: int = 25) -> dict | None:
    """Ask dnsx for the record, because the recon stage keeps only the first column of its answer.

    `subdomains/resolved.txt` is built with `dnsx -resp -a | awk '{print $1}'`, so the CNAME target is thrown
    away at resolution time and cannot be recovered later from the results directory. This is the one place
    that asks again, for the few hosts a takeover fingerprint names, and it says nothing when dnsx is absent
    rather than inventing a record.
    """
    if not shutil.which("dnsx"):
        return None
    try:
        r = subprocess.run(["dnsx", "-silent", "-cname", "-resp", "-t", "5", "-retry", "1"],
                           input=host + "\n", capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in (r.stdout or "").splitlines():
        m = DNS_LINE_RE.match(line.strip())
        if not m:
            continue
        target = (m.group("t1") or m.group("t2") or "").strip().strip(".")
        if target and target.lower() != host.lower():
            return {"record": f"CNAME {host} -> {target}", "points_at": target.lower(), "source": "dnsx"}
    return None


def claimable_index(rd: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in _read_lines(rd, CLAIMABLE_FILE):
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(row.get("host") or "").lower().strip(".")
        reason = str(row.get("reason") or "").strip()
        if host and reason:
            out[host] = {"reason": reason, "source": str(row.get("source") or CLAIMABLE_FILE),
                         "observed_at": str(row.get("observed_at") or "")}
    return out


def candidates(rd: Path) -> list[dict]:
    """Every host some instrument called a takeover fingerprint, merged by host, first sighting wins the line."""
    out: dict[str, dict] = {}

    def add(host: str, service: str, source: str, line: str, cname: str = "") -> None:
        host = host.lower().strip(".")
        if not host:
            return
        row = out.setdefault(host, {"host": host, "service": "", "source": source, "line": line, "cname": ""})
        if service and not row["service"]:
            row["service"] = service
        if cname and not row["cname"]:
            row["cname"] = cname

    for line in _read_lines(rd, SUBZY_FILE):
        m = SUBZY_RE.search(line)
        if m:
            add(m.group("host"), m.group("service") or "", SUBZY_FILE, line)
        else:
            add(_host_of(line), "", SUBZY_FILE, line)
    for rel in NUCLEI_FILES:
        for line in _read_lines(rd, rel):
            if rel.endswith(".jsonl"):
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    add(_host_of(line), "", rel, line)
                    continue
                info = row.get("info") if isinstance(row.get("info"), dict) else {}
                host = str(row.get("host") or _host_of(str(row.get("matched-at") or "")) or "").lower()
                ext = row.get("extracted-results") or row.get("extracted_results") or []
                cname = ""
                for item in ext if isinstance(ext, list) else [ext]:
                    cand = str(item or "").strip().strip(".")
                    if cand and "." in cand and not cand.startswith("http"):
                        cname = cand.lower()
                        break
                add(host, str(info.get("name") or ""), rel, line, cname)
            else:
                add(_host_of(line), "", rel, line)
    return list(out.values())


def missing_facts(facts: dict) -> list[str]:
    """The facts a takeover lead cannot ship without, named the way the refusal sentence will read."""
    missing = []
    if not str(facts.get("record") or "").strip():
        missing.append("no DNS record")
    if not str(facts.get("points_at") or "").strip():
        missing.append("no target for the record")
    if not str(facts.get("claimable") or "").strip():
        missing.append("no proof the target is claimable")
    return missing


def build(rd: Path, resolve: bool = True) -> dict:
    dns = parse_dns_capture(rd)
    claim = claimable_index(rd)
    leads: list[dict] = []
    refused: list[dict] = []

    for cand in candidates(rd):
        host = cand["host"]
        facts = dict(dns.get(host) or {})
        if not facts and cand.get("cname"):
            facts = {"record": f"CNAME {host} -> {cand['cname']}", "points_at": cand["cname"],
                     "source": cand["source"]}
        if not facts and resolve:
            facts = dnsx_capture(host) or {}
        proof = claim.get(host)
        takeover = {
            "record": str(facts.get("record") or ""),
            "points_at": str(facts.get("points_at") or ""),
            "claimable": str((proof or {}).get("reason") or ""),
            "claimable_source": str((proof or {}).get("source") or ""),
            "fingerprint": cand.get("service") or "",
        }
        missing = missing_facts(takeover)
        row = {"host": host, "service": cand.get("service") or "", "line": cand["line"],
               "source": cand["source"], "takeover": takeover}
        if missing:
            refused.append({**row, "missing": missing,
                            "reason": "takeover fingerprint: " + "; ".join(missing)})
        else:
            leads.append(row)

    (rd / LEADS_OUT).parent.mkdir(parents=True, exist_ok=True)
    (rd / LEADS_OUT).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in leads), encoding="utf-8")
    (rd / REFUSED_OUT).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in refused),
                                  encoding="utf-8")
    return {"candidates": len(leads) + len(refused), "leads": leads, "refused": refused}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--no-resolve", action="store_true",
                    help="read captured records only; never call dnsx")
    args = ap.parse_args(argv)
    out = build(Path(args.results_dir), resolve=not args.no_resolve)
    print(f"takeover: candidates={out['candidates']} leads={len(out['leads'])} refused={len(out['refused'])}")
    for r in out["refused"]:
        print(f"  refused {r['host']}: {r['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
