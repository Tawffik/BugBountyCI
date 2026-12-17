#!/usr/bin/env python3
"""Measure one Zero Track run as a funnel, from that run's own logs and artifact.

The point of this script is that a lane does not have to re-derive the numbers by hand, and that every number
comes with the instrument that produced it. It reads only what the run itself wrote:

  * the run's step logs, for the counts each stage prints in its own words;
  * the run's artifact, for `recon/S2-hosts`, `recon/S2-live`, `recon/S3-endpoints`, `recon/COVERAGE`,
    `triage/leads.jsonl` and `triage/final_report.json`;
  * the current exporter, run against the artifact tree, for what the handoff would actually ship.

    GITHUB_TOKEN=... python3 scripts/measure_funnel.py 49649482239
    GITHUB_TOKEN=... python3 scripts/measure_funnel.py 49649482239 --json

Nothing here confirms a finding. A lead is a lead.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

REPO = "Tawffik/BugBountyCI"
HERE = os.path.dirname(os.path.abspath(__file__))

# Each key is one line a stage prints in its own words. A number with no key is a number nobody can check.
PATTERNS = {
    "subdomains_total": r"Total subdomains:\s*(\d+)",
    "dnsx_resolved": r"dnsx resolved count:\s*(\d+) \(raw=(\d+)\)",
    "scope_recheck": r"scope re-check at point of use:\s*candidates=(\d+) kept=(\d+) dropped=(\d+)",
    "live_hosts": r"Live hosts:\s*(\d+)",
    "url_breakdown": r"URL source breakdown:\s*(.+)",
    "js_files": r"JS files found \(round 1[^)]*\):\s*(\d+)",
    "js_endpoints": r"API endpoints \(from JS content\):\s*(\d+) \| Secrets:\s*(\d+)",
    "triage": r"Triage: auto_confirmed=(\d+) validation_required=(\d+) leads=(\d+) observed=(\d+)",
    "handoff": r"handoff:\s*(\S+) \(assets=(\d+), leads=(\d+)\)",
    "recon_coverage": r'\{"phase": "recon_stage".*?\}',
}


def api(path, token, raw=False):
    req = urllib.request.Request("https://api.github.com" + path,
                                 headers={"Authorization": "token " + token,
                                          "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    return data if raw else json.loads(data.decode())


class _DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Artifact zips redirect to signed object storage, which rejects a forwarded Authorization header.

    Without this the download fails with `403 Server failed to authenticate the request`, which reads like a
    token problem and is not one: the token is fine, the header is being carried somewhere it must not go.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and "api.github.com" not in newurl:
            for store in (new.headers, new.unredirected_hdrs):
                for key in [k for k in store if k.lower() == "authorization"]:
                    store.pop(key, None)
        return new


def download(url, token, dest):
    opener = urllib.request.build_opener(_DropAuthOnRedirect)
    req = urllib.request.Request(url, headers={"Authorization": "token " + token})
    with opener.open(req, timeout=300) as r, open(dest, "wb") as fh:
        fh.write(r.read())


def _texts(logdir):
    """Every .txt under the log directory, in order.

    A completed run is archived as one file per step; a failed run is archived as one combined log plus
    system.txt. Walking instead of listing means the same code reads both, which matters because the runs worth
    measuring are usually the failed ones.
    """
    for root, dirs, files in os.walk(logdir):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".txt"):
                yield name, os.path.join(root, name)


def grep_steps(logdir, patterns):
    out = {}
    for name, path in _texts(logdir):
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for key, rx in patterns.items():
            if key in out:
                continue
            m = re.search(rx, text)
            if m:
                out[key] = {"value": m.groups() or m.group(0), "step": name}
    return out


def collectors(logdir):
    """Per-collector URL counts, from the URL Collection step's own summary lines."""
    found = {}
    for name, path in _texts(logdir):
        text = open(path, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"^\S+\s+(\w+)\s+(ok|broken|absent|not_configured|empty)\s*\(?(\d+)?\)?", text, re.M):
            found.setdefault(m.group(1), {"status": m.group(2), "count": m.group(3) or "0"})
    return found


def _tsv_rows(path: str):
    """Data rows in an S2/S3 TSV, header excluded. None when the file is not there - a missing file is not a zero."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            rows = [l for l in f if l.strip()]
        return max(len(rows) - 1, 0)
    except OSError:
        return None


def endpoint_split(path: str, probed_hosts=None) -> dict:
    """Split endpoint-inventory rows by what each row actually is.

    Run 49923903214 wrote 138 rows: 33 were a bare host root, and 12 named a host that was never probed. Every
    reader that counted "endpoints" counted all 138, so the number named an inventory size while it read like a
    count of paths someone could ask for. The kind comes from the row's own `endpoint_kind` column when the run
    wrote one, and from the URL when the artifact predates it.
    """
    rows = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    continue
                rows.append(line.rstrip("\n").split("\t"))
    except OSError:
        return {"paths": None, "host_roots": None, "host_not_probed": None, "rows": None}
    if rows and rows[0] and rows[0][0].strip().lower() == "endpoint":
        rows = rows[1:]
    paths = host_roots = not_probed = 0
    for cells in rows:
        url = (cells[0] if cells else "").strip()
        if not url:
            continue
        kind = cells[8].strip() if len(cells) > 8 and cells[8].strip() else ""
        if not kind:
            try:
                from urllib.parse import urlparse
                kind = "host root" if (urlparse(url).path or "") in ("", "/") else "path"
            except Exception:  # noqa: BLE001
                kind = "path"
        if kind == "host root":
            host_roots += 1
        else:
            paths += 1
        status = cells[7].strip() if len(cells) > 7 else ""
        if status == "not probed":
            not_probed += 1
        elif probed_hosts is not None and status == "":
            # Artifacts written before the host_status column: ask the run's own probe file instead. A host the
            # probe file never mentions was not probed, and "not probed" is not "not live".
            try:
                from urllib.parse import urlparse
                if (urlparse(url).netloc or "").lower() not in probed_hosts:
                    not_probed += 1
            except Exception:  # noqa: BLE001
                pass
    return {"paths": paths, "host_roots": host_roots, "host_not_probed": not_probed, "rows": len(rows)}


def funnel_from_artifact(results: str) -> dict:
    """The funnel numbers, each with the file that produced it and the definition it is a count of.

    `live` has one definition here, because a run's tree holds three files that look like it: `recon/S2-live-*.tsv` (an
    httpx answer matched to a host that passed the scope check), `live/verified.txt` (hosts counted before the scope
    check) and `live/live.txt` (URLs httpx returned, including bare IP literals - 327 lines for 100 hosts on run
    49649482239). The other two are carried under `named_not_live` with what they are, so nobody has to guess which
    number a reader means, and the report script prints the same definition (defect 11).
    """
    recon = os.path.join(results, "recon")
    out: dict = {}

    def pick(prefix: str, suffix: str = ".tsv"):
        if not os.path.isdir(recon):
            return None
        for f in sorted(os.listdir(recon)):
            if f.startswith(prefix) and f.endswith(suffix):
                return os.path.join(recon, f)
        return None

    for key, prefix, definition in (
        ("hosts_in_scope", "S2-hosts", "a host that passed the programme's deny list and the scope check"),
        ("live", "S2-live", "an httpx answer matched to a scope-passing host"),
    ):
        path = pick(prefix)
        if path:
            out[key] = {"value": _tsv_rows(path), "instrument": os.path.relpath(path, results),
                        "definition": definition}
    ep_path = pick("S3-endpoints")
    if ep_path:
        live_path = pick("S2-live")
        probed = None
        if live_path:
            try:
                with open(live_path, encoding="utf-8", errors="replace") as f:
                    probed = {line.split("\t")[0].strip().lower() for line in f if line.strip()}
                probed.discard("host")
            except OSError:
                probed = None
        split = endpoint_split(ep_path, probed)
        out["endpoints"] = {
            "value": split["paths"],
            "instrument": os.path.relpath(ep_path, results),
            "definition": ("path-bearing endpoint rows: a row whose URL names a path. Rows that are a bare host "
                           "root are counted apart (host_roots), and so are rows whose host was never probed "
                           "(host_not_probed), because a host that answered is not a path anyone asked for and a "
                           "host nobody probed is not a host that had nothing"),
            "host_roots": split["host_roots"],
            "host_not_probed": split["host_not_probed"],
            "rows": split["rows"],
        }

    # Which kind of nothing the lead stage produced. A zero from a stage with no signal sources is not a statement
    # about the target, and the run's own summary already knows the difference - it just was not being read here.
    summary_path = os.path.join(results, "triage", "triage_summary.json")
    if os.path.isfile(summary_path):
        try:
            with open(summary_path, encoding="utf-8", errors="replace") as f:
                ts = json.load(f)
        except (OSError, ValueError):
            ts = {}
        pop = ts.get("populations") or {}
        endpoints = pop.get("endpoints")
        sources = pop.get("sources_present")
        empty_sources = ts.get("sources_empty") or []
        leads = ts.get("leads")
        if endpoints == 0:
            kind = ("nothing to look at: the lead stage considered no endpoints, so this run measured no surface "
                    "for it to work on")
        elif sources == 0:
            kind = ("nothing looked at: the lead stage had no signal source to read, so its zero is about the "
                    "dispatch and not about the target - sources_absent names every source it wanted")
        elif (pop.get("signal_lines") or 0) == 0 and empty_sources:
            kind = ("nothing found: the stage read %d source(s) and %d of them held nothing, so the tools ran and "
                    "the answer is that nothing of that kind was there"
                    % (sources, len(empty_sources)))
        elif leads == 0:
            kind = ("nothing found: the lead stage read %s signal line(s) over %s endpoint(s) and no rule fired"
                    % (pop.get("signal_lines"), endpoints))
        else:
            kind = "%s lead(s) produced over %s endpoint(s)" % (leads, endpoints)
        out["lead_stage"] = {
            "considered": ts.get("considered"),
            "leads": leads,
            "refused_by_reason": ts.get("refused_by_reason") or {},
            "populations": pop,
            "sources_absent": ts.get("sources_absent") or [],
            "sources_empty": empty_sources,
            "kind_of_zero": kind,
            "instrument": "triage/triage_summary.json",
        }

    for rel, what in (("live/verified.txt", "hosts verified before the scope check - not the live count"),
                      ("live/live.txt", "URLs httpx returned, including bare IP literals - not a host count")):
        path = os.path.join(results, rel)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                out.setdefault("named_not_live", {})[rel] = {
                    "value": sum(1 for l in f if l.strip()), "what_it_is": what}
    return out


def measure(run_id, token, repo_dir=None):
    run = api(f"/repos/{REPO}/actions/runs/{run_id}", token)
    jobs = api(f"/repos/{REPO}/actions/runs/{run_id}/jobs", token)["jobs"]
    steps = [s for j in jobs for s in j["steps"]]
    out = {
        "run": {"id": run_id, "status": run["status"], "conclusion": run["conclusion"],
                "head_sha": run["head_sha"][:9], "created_at": run["created_at"],
                "updated_at": run.get("updated_at")},
        "steps": {"total": len(steps),
                  "failed": [s["name"] for s in steps if s.get("conclusion") == "failure"],
                  "skipped": len([s for s in steps if s.get("conclusion") == "skipped"])},
        "stages": {}, "collectors": {}, "artifact": {}, "gate": [],
    }
    work = tempfile.mkdtemp(prefix=f"funnel-{run_id}-")
    try:
        logs_zip = os.path.join(work, "logs.zip")
        download(f"https://api.github.com/repos/{REPO}/actions/runs/{run_id}/logs", token, logs_zip)
        logdir = os.path.join(work, "logs")
        with zipfile.ZipFile(logs_zip) as z:
            z.extractall(logdir)
        out["stages"] = grep_steps(logdir, PATTERNS)
        out["collectors"] = collectors(logdir)
        for name, path in _texts(logdir):
            if "Phase Failure Gate" not in name and "system" not in name:
                continue
            text = open(path, encoding="utf-8", errors="replace").read()
            if "did not measure what it reports" in text or "phase failure gate" in text:
                out["gate"] = [l.split("##[error]", 1)[1].strip() for l in text.splitlines() if "##[error]" in l]
        arts = api(f"/repos/{REPO}/actions/runs/{run_id}/artifacts", token).get("artifacts", [])
        if arts:
            art = arts[0]
            out["artifact"] = {"id": art["id"], "name": art["name"], "bytes": art["size_in_bytes"]}
            zpath = os.path.join(work, "art.zip")
            download(f"https://api.github.com/repos/{REPO}/actions/artifacts/{art['id']}/zip", token, zpath)
            artdir = os.path.join(work, "art")
            with zipfile.ZipFile(zpath) as z:
                z.extractall(artdir)
            results = None
            for root, dirs, _ in os.walk(artdir):
                if "triage" in dirs:
                    results = root
            if results:
                out["artifact"]["results"] = results
                leads_path = os.path.join(results, "triage", "leads.jsonl")
                if os.path.exists(leads_path):
                    rows = [json.loads(l) for l in open(leads_path) if l.strip()]
                    kinds = {}
                    for r in rows:
                        kinds[r.get("type")] = kinds.get(r.get("type"), 0) + 1
                    out["leads"] = {"rows": len(rows),
                                    "with_host": sum(1 for r in rows if r.get("host")),
                                    "with_evidence_ref": sum(1 for r in rows
                                                             if r.get("evidence_ref") or r.get("evidence_path")),
                                    "by_type": kinds}
                for name in ("final_report.json", "triage_summary.json"):
                    p = os.path.join(results, "triage", name)
                    if os.path.exists(p):
                        d = json.load(open(p))
                        out.setdefault("triage", {})[name] = d.get("metrics") or d
                out["funnel"] = funnel_from_artifact(results)
                recon = os.path.join(results, "recon")
                if os.path.isdir(recon):
                    cov = [f for f in os.listdir(recon) if f.startswith("COVERAGE") and f.endswith(".json")]
                    if cov:
                        d = json.load(open(os.path.join(recon, cov[0])))
                        kinds = {}
                        for r in d.get("refusals", []):
                            kinds[r.get("kind")] = kinds.get(r.get("kind"), 0) + 1
                        out["recon"] = {"refusals": len(d.get("refusals", [])), "refusal_kinds": kinds,
                                        "not_searched": [n.get("source") for n in d.get("not_searched", [])],
                                        "notes": d.get("notes", [])}
                if repo_dir:
                    exporter = os.path.join(repo_dir, "scripts", "export_agent_handoff.py")
                    if os.path.exists(exporter):
                        hand = os.path.join(work, "handoff")
                        r = subprocess.run([sys.executable, exporter, "--results", results,
                                            "--target", run.get("display_title", "target"),
                                            "--out", hand, "--program", "measured"],
                                           capture_output=True, text=True)
                        out["exporter"] = {"exit": r.returncode,
                                           "last_line": (r.stdout.strip().splitlines() or [""])[-1]}
    finally:
        out["work_dir"] = work
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_id")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--repo-dir", default=os.path.dirname(HERE))
    a = ap.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        print("no GITHUB_TOKEN in the environment", file=sys.stderr)
        return 2
    out = measure(a.run_id, token, a.repo_dir)
    if a.json:
        print(json.dumps(out, indent=2))
        return 0
    r = out["run"]
    print(f"run {r['id']}  {r['status']}/{r['conclusion']}  head={r['head_sha']}  {r['created_at']} -> {r['updated_at']}")
    print(f"steps: {out['steps']['total']} total, {len(out['steps']['failed'])} failed, {out['steps']['skipped']} skipped")
    print("\nstages (each number is the stage's own printed line):")
    for k, v in out["stages"].items():
        print(f"  {k:18} {v['value']}   <- {v['step'][:60]}")
    if out["collectors"]:
        print("\ncollectors:")
        for k, v in sorted(out["collectors"].items()):
            print(f"  {k:12} {v['status']:14} {v['count']}")
    if out.get("recon"):
        print(f"\nrecon refusals: {out['recon']['refusals']} {out['recon']['refusal_kinds']}")
        print(f"  not searched: {out['recon']['not_searched']}")
        for n in out["recon"]["notes"]:
            print(f"  note: {n[:150]}")
    if out.get("leads"):
        l = out["leads"]
        print(f"\nleads: {l['rows']} rows, {l['with_host']} naming a host, {l['with_evidence_ref']} carrying an evidence reference")
        print(f"  by type: {l['by_type']}")
    if out.get("triage"):
        for k, v in out["triage"].items():
            print(f"  {k}: {json.dumps(v)[:300]}")
    if out.get("exporter"):
        print(f"\nexporter: exit {out['exporter']['exit']} - {out['exporter']['last_line']}")
    if out["gate"]:
        print(f"\nphase gate: {len(out['gate'])} reason(s)")
        for g in out["gate"][:10]:
            print("  " + g[:160])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
