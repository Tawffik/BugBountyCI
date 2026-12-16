#!/usr/bin/env python3
"""export_sra_handoff.py — BBCI → SRA consumer projection (NOT the Research Agent).

Reads a BugBountyCI results directory and writes meta/sra_handoff.json in the
fixture shape expected by security-research-agent ReconResultAdapter /
bbci_contract.normalize_bbci_artifact:

  primary_host, hosts, endpoints[{method,path,host}], technologies, urls, source

Does NOT import SRA code. Does NOT claim vulnerabilities. Boundary:
  BugBountyCI → this projection → (external) ReconResultAdapter → SRA

The shape it writes is a named contract: schemas/bbci_sra_handoff.v1.schema.json. This file names the
contract, never the consumer: tests/test_sra_handoff_schema.py builds this output and validates it against
that file, so the envelope and its schema cannot drift apart without a test failing.

"""
from __future__ import annotations

import argparse
import json
import os
import re
from urllib.parse import urlparse


def _load_json(path: str):
    if not os.path.isfile(path):
        return None
    with open(path, "r", errors="ignore") as f:
        return json.load(f)


def _load_jsonl(path: str, limit: int = 5000) -> list:
    if not os.path.isfile(path):
        return []
    rows = []
    with open(path, "r", errors="ignore") as f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _host_from_url(u: str) -> str:
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def _origin_from_url(u: str) -> str | None:
    """scheme://host[:port] for an absolute http(s) URL, else None. The base a relative path was observed against."""
    try:
        p = urlparse(str(u or ""))
    except Exception:
        return None
    if p.scheme in ("http", "https") and p.netloc:
        return "%s://%s" % (p.scheme, p.netloc)
    return None


def provenance_present(provenance: str, roots) -> bool:
    """Is the file a row cites actually in the tree this handoff was built from?

    A row that cites `detection/parameter_intelligence.json` is only checkable if that file exists somewhere a
    reader can open. Measured 2026-08-16: 1,228 of the 1,240 endpoint rows in the four committed handoffs cite a
    file no repository holds, so nobody downstream can check any of them. The rule lives here, beside the writer,
    and `--audit-handoff` runs this same function over a written handoff, so the number is counted by the rule
    rather than by a query written next to it.
    """
    if not provenance:
        return False
    rel = str(provenance).split("#", 1)[0].strip()
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        return False
    for root in roots:
        if root and os.path.isfile(os.path.join(root, rel)):
            return True
    return False


def _path_from_url(u: str) -> str:
    try:
        p = urlparse(u)
        path = p.path or "/"
        if p.query:
            return path  # params tracked separately; path only for endpoint identity
        return path
    except Exception:
        return u if u.startswith("/") else "/"


def build_handoff(results_dir: str) -> dict:
    rd = results_dir
    rexp = _load_json(os.path.join(rd, "meta", "recon_export.json")) or {}
    tp = _load_json(os.path.join(rd, "meta", "target_profile.json")) or {}
    eh = _load_json(os.path.join(rd, "meta", "engine_health.json")) or {}

    target = (
        str(rexp.get("target") or tp.get("target") or "").strip()
        or "unknown"
    )
    run_id = str(rexp.get("run_id") or tp.get("run_id") or "").strip()

    hosts: list[str] = []
    for row in _load_jsonl(os.path.join(rd, "meta", "hosts.jsonl"), limit=2000):
        h = row.get("host") or row.get("hostname") or ""
        if h and h not in hosts:
            hosts.append(str(h).lower())
    if target and target not in hosts:
        hosts.insert(0, target)

    endpoints: list[dict] = []
    seen = set()

    def add_ep(method: str, path: str, host: str, params: list | None = None, provenance: str = "",
               base: str | None = None):
        """One endpoint row. `base` is the absolute origin the path was observed against, or None.

        A row with `base: None` and a relative path is not testable: no host is known for it, so a request built from
        it would be aimed at whatever host the caller guessed. It is written with an empty host and `testable: false`
        so the row is visibly untestable rather than quietly wrong.
        """
        method = (method or "GET").upper()
        path = path or "/"
        host = (host or "").lower()
        if not path.startswith("/") and not path.startswith("http"):
            path = "/" + path
        # If absolute URL given as path, split
        if path.startswith("http"):
            base = base or _origin_from_url(path)
            host = _host_from_url(path) or host
            path = _path_from_url(path)
        testable = bool(base)
        if not testable:
            host = ""
        key = (method, path, host, base)
        if key in seen:
            return
        seen.add(key)
        rec = {
            "method": method,
            "path": path[:300],
            "host": host,
            "base": base,
            "testable": testable,
            "auth_required": None,
            "parameters": params or [],
        }
        if provenance:
            rec["provenance"] = provenance[:200]
        endpoints.append(rec)

    # endpoints.jsonl
    for row in _load_jsonl(os.path.join(rd, "meta", "endpoints.jsonl")):
        ep = row.get("endpoint") or row.get("path") or row.get("url") or ""
        host = row.get("host") or _host_from_url(str(ep)) or target
        prov = str(row.get("provenance") or "meta/endpoints.jsonl")
        if str(ep).startswith("http"):
            add_ep("GET", str(ep), host, provenance=prov)
        elif ep:
            # The row names its own host, so that host is the base it was observed against.
            add_ep("GET", str(ep), host, provenance=prov,
                   base=("https://" + str(host).lower()) if host else None)

    # parameters.jsonl → attach param names when path matches
    param_by_path: dict[str, list] = {}
    for row in _load_jsonl(os.path.join(rd, "meta", "parameters.jsonl")):
        path = row.get("path") or row.get("endpoint") or ""
        name = row.get("parameter") or row.get("name") or ""
        if path and name:
            param_by_path.setdefault(str(path), [])
            if name not in param_by_path[str(path)]:
                param_by_path[str(path)].append(str(name))

    # LinkFinder API routes (high research value for capital-like targets)
    lf = os.path.join(rd, "js_deep", "linkfinder_normalized.jsonl")
    for rec in _load_jsonl(lf, limit=8000):
        if rec.get("classification") != "API_ROUTE":
            continue
        raw = (rec.get("resolved_url") or rec.get("raw_value") or "").strip().rstrip("\\")
        if not raw or raw.lower().endswith((".js", ".css", ".map")):
            continue
        # The base the extractor recorded for this path, never the target's apex. A relative path whose bundle
        # named no scheme has base None: it keeps its place in the handoff, is visibly untestable, and does not
        # inherit a host from the normaliser (2026-12-16: that inheritance aimed rows at an apex that 301'd away,
        # and at routes that never existed).
        base = rec.get("base") if isinstance(rec.get("base"), str) else None
        if base and not raw.startswith("http"):
            host = _host_from_url(base)
        else:
            host = _host_from_url(raw) if raw.startswith("http") else ""
        path = _path_from_url(raw) if raw.startswith("http") else (raw if raw.startswith("/") else "/" + raw)
        params = param_by_path.get(path) or param_by_path.get(raw) or []
        add_ep("GET", path, host, params=params, provenance="js_deep/linkfinder_normalized.jsonl", base=base)

    # A row whose provenance file is not in the tree this handoff was built from is a row nobody downstream can
    # check. It is refused here rather than carried, and the count is written into `limitations` so a reader of the
    # handoff can see what was dropped and why. Rows that name no provenance are not this rule's business: they make
    # no claim to check.
    refused_rows: dict[str, int] = {}
    kept: list[dict] = []
    for rec in endpoints:
        prov = str(rec.get("provenance") or "")
        if not prov or provenance_present(prov, [rd]):
            kept.append(rec)
        else:
            refused_rows[prov] = refused_rows.get(prov, 0) + 1
    endpoints = kept

    # urls.jsonl sample for surface (capped)
    urls = []
    for row in _load_jsonl(os.path.join(rd, "meta", "urls.jsonl"), limit=200):
        u = row.get("url") or row.get("value") or ""
        if u and u not in urls:
            urls.append(str(u)[:500])

    technologies = []
    for key in ("technologies", "tech", "stack"):
        v = tp.get(key) or rexp.get(key)
        if isinstance(v, list):
            technologies.extend(str(x) for x in v)

    # Additive BBCI intelligence summary (not SRA schema requirements)
    rel_counts: dict[str, int] = {}
    for row in _load_jsonl(os.path.join(rd, "meta", "relationships.jsonl"), limit=5000):
        rt = str(row.get("type") or "UNKNOWN")
        rel_counts[rt] = rel_counts.get(rt, 0) + 1
    sc = _load_json(os.path.join(rd, "meta", "secret_candidates_si4.json")) or _load_json(
        os.path.join(rd, "meta", "secret_candidates.json")
    ) or {}
    secret_n = len(sc.get("candidates") or [])

    handoff = {
        "schema": "bugbountyci.sra_handoff.v1",
        "recon_id": run_id or f"bbci-{target}",
        "source": "bugbountyci.recon_export.v1",
        "primary_host": target,
        "hosts": hosts[:500],
        "technologies": list(dict.fromkeys(technologies))[:100],
        "endpoints": endpoints[:400],
        "urls": urls[:200],
        "actors": [],
        "resources": [],
        "engine_health_overall": eh.get("overall"),
        "limitations": (list(eh.get("flags") or [])[:20]
                        + (["%d endpoint row(s) refused: their provenance file is absent from the tree (%s)"
                            % (sum(refused_rows.values()),
                               ", ".join("%s x%d" % (k, v) for k, v in sorted(refused_rows.items())))]
                           if refused_rows else [])),
        "boundary": "BugBountyCI producer projection only; not SRA reasoning",
        "bbci_artifacts": {
            "recon_export": "meta/recon_export.json",
            "target_profile": "meta/target_profile.json",
            "hunter_queue": "detection/hunter_queue.md",
            "relationships": "meta/relationships.jsonl",
            "secret_candidates_si4": "meta/secret_candidates_si4.json",
            "secret_suppressed": "meta/secret_suppressed.jsonl",
        },
        "bbci_intelligence_summary": {
            "relationship_type_counts": rel_counts,
            "secret_candidates": secret_n,
            "note": "Summary only; not vulnerability claims; SI not promoted to Hunter",
        },
    }
    return handoff


def audit_handoff(path: str, roots) -> dict:
    """Run the same provenance rule over a handoff that was already written, and count what it refuses."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rows = doc.get("endpoints") or []
    per: dict[str, dict[str, int]] = {}
    refused = 0
    unprovenanced = 0
    for rec in rows:
        prov = str(rec.get("provenance") or "")
        if not prov:
            unprovenanced += 1
            continue
        bucket = per.setdefault(prov, {"present": 0, "refused": 0})
        if provenance_present(prov, roots):
            bucket["present"] += 1
        else:
            bucket["refused"] += 1
            refused += 1
    return {"handoff": path, "rows": len(rows), "refused": refused, "unprovenanced": unprovenanced,
            "by_provenance": per}


def minimal_contract_ok(doc: dict) -> tuple[bool, list[str]]:
    """Mirror SRA bbci_contract required field without importing SRA."""
    errs = []
    if not isinstance(doc, dict):
        return False, ["not_object"]
    if not str(doc.get("primary_host") or "").strip():
        errs.append("missing primary_host")
    if not isinstance(doc.get("endpoints"), list):
        errs.append("endpoints must be list")
    return (len(errs) == 0, errs)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir")
    ap.add_argument("--audit-handoff", help="count the endpoint rows a written handoff carries whose provenance "
                                            "file is absent from every --tree")
    ap.add_argument("--tree", action="append", default=[],
                    help="a directory the provenance path may resolve under; repeatable")
    args = ap.parse_args(argv)
    if args.audit_handoff:
        res = audit_handoff(args.audit_handoff, args.tree)
        print("%s: %d endpoint row(s), %d refused (provenance file absent from the tree), %d with no provenance"
              % (res["handoff"], res["rows"], res["refused"], res["unprovenanced"]))
        for prov, counts in sorted(res["by_provenance"].items()):
            print("  %-46s present %4d  refused %4d" % (prov, counts["present"], counts["refused"]))
        return 0
    if not args.results_dir:
        ap.error("--results-dir is required unless --audit-handoff is given")
    rd = args.results_dir
    doc = build_handoff(rd)
    out = os.path.join(rd, "meta", "sra_handoff.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    ok, errs = minimal_contract_ok(doc)
    print(
        f"✅ sra_handoff: primary_host={doc.get('primary_host')} "
        f"hosts={len(doc.get('hosts') or [])} endpoints={len(doc.get('endpoints') or [])} "
        f"contract_ok={ok}"
    )
    if not ok:
        for e in errs:
            print(" ", e)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
