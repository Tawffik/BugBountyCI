#!/usr/bin/env python3
"""
pipeline/detection/metrics_builder.py

Priority 1 roadmap item (docs/V2_ROADMAP.md §6.1): a real Metrics
Baseline instead of judging every run qualitatively. Motivated
directly by manually reviewing okx.com's 6 "INTERESTING" hunter_queue
entries and discovering 5 of them were near-identical byte-length
diffs on the same 2 hosts — almost certainly one SPA catch-all-router
false-positive pattern reported 6 times, not 6 independent signals.
This file automates that exact analysis (near_duplicate_clusters)
instead of requiring a manual chart/eyeball review every time.

Reads:
  <RD>/detection/engine_results.json    (Access-Control, Open Redirect, ...)
  <RD>/smart-fuzzing/response_diffs.json (treated as a pseudo-engine
                                           'smart-fuzzing/response_diff'
                                           since it isn't on the
                                           Detection Engine Framework)

Writes:
  <RD>/detection/metrics.json
"""
import argparse
import json
import os
from collections import defaultdict


def load_engine_results(results_dir: str) -> tuple:
    """Return (results_list, load_status).

    load_status: ok | missing | malformed | unexpected_type
    Malformed must not look like an empty successful run.
    """
    path = os.path.join(results_dir, "detection", "engine_results.json")
    if not os.path.isfile(path):
        return [], "missing"
    try:
        with open(path, "r", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError):
        return [], "malformed"
    if data is None:
        return [], "malformed"
    if isinstance(data, dict):
        # Single engine object or wrapper
        if "engine" in data:
            return [data], "ok"
        if "results" in data and isinstance(data["results"], list):
            return data["results"], "ok"
        return [], "unexpected_type"
    if not isinstance(data, list):
        return [], "unexpected_type"
    return data, "ok"


def load_smart_fuzzing_as_pseudo_engine(results_dir: str) -> tuple:
    """Return (pseudo_engine_or_None, load_status).

    load_status: ok | missing | malformed | unexpected_type
    """
    path = os.path.join(results_dir, "smart-fuzzing", "response_diffs.json")
    if not os.path.isfile(path):
        return None, "missing"
    try:
        with open(path, "r", errors="ignore") as f:
            diffs = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError):
        return None, "malformed"
    if not isinstance(diffs, list):
        return None, "unexpected_type"

    evidence = [{
        "classification": d.get("classification", "UNKNOWN"),
        "candidate": {"target": d.get("url", "?")},
        "reason": d.get("reason", ""),
        "stable": None,
        "length": d.get("length"),
        "details": {"response": {"length": d.get("length"), "status": d.get("status")}},
    } for d in diffs]
    return ({
        "engine": "smart-fuzzing/response_diff",
        "ran": True,
        "error": None,
        "candidates_generated": len(diffs),
        "evidence": evidence,
        "duration_s": 0.0,
    }, "ok")


def _signal_precision(counts: dict) -> float:
    """(LEAD+HIGH_SIGNAL+CONFIRMED+INTERESTING) / total evidence.
    INTERESTING is response_diff.py's own legacy label (it predates the
    Detection Engine Framework's 5-label enum) — it means the same
    thing as LEAD/HIGH_SIGNAL (a real signal worth attention), so it
    must count here too. Found via a real bug on the first real test
    of this file (okx.com data): without this, a run with 6 genuine
    INTERESTING hits and 0 Framework-labeled evidence reported
    'signal precision: 0.0', which is simply wrong. NOISE/DUPLICATE/
    UNKNOWN still don't count. Returns 0.0 if there's no evidence at
    all (not None - a run with zero evidence has zero precision to
    report, not 'no data', so downstream consumers can always treat
    this as a number)."""
    total = sum(counts.values())
    if total == 0:
        return 0.0
    signal = (counts.get("LEAD", 0) + counts.get("HIGH_SIGNAL", 0)
              + counts.get("CONFIRMED", 0) + counts.get("INTERESTING", 0)
              + counts.get("AUTH_REQUIRED", 0) + counts.get("SERVER_ERROR", 0)
              + counts.get("REDIRECT", 0))
    return round(signal / total, 3)


def detect_near_duplicate_clusters(evidence: list, byte_tolerance: int = 500) -> list:
    """Cluster near-duplicate signals per host.

    Two mechanisms (audit §8 — zero clusters with 103 DUPLICATE is inconsistent):
    1) Same host + similar "differs by N bytes" reason bucket (legacy).
    2) Same host + same classification + same rounded length (from details/mutation).
    """
    import re
    from urllib.parse import urlsplit

    by_host_bucket = defaultdict(list)
    by_host_len = defaultdict(list)

    for e in evidence:
        cls = e.get("classification") or ""
        if cls not in (
            "INTERESTING", "LEAD", "HIGH_SIGNAL", "AUTH_REQUIRED",
            "SERVER_ERROR", "REDIRECT", "DUPLICATE",
        ):
            continue
        target = (e.get("candidate") or {}).get("target") or e.get("target") or ""
        try:
            host = urlsplit(target).netloc or "unknown-host"
        except Exception:
            host = "unknown-host"

        m = re.search(r"differs by (\d+) bytes", e.get("reason") or "")
        if m:
            byte_diff = int(m.group(1))
            bucket = byte_diff // byte_tolerance
            by_host_bucket[(host, bucket)].append({"target": target, "byte_diff": byte_diff, "classification": cls})

        length = None
        details = e.get("details") or {}
        if isinstance(details, dict):
            mr = details.get("mutation_response") or details.get("response") or {}
            if isinstance(mr, dict) and mr.get("length") is not None:
                length = int(mr.get("length") or 0)
        if length is None and e.get("length") is not None:
            try:
                length = int(e.get("length") or 0)
            except (TypeError, ValueError):
                length = None
        if length is not None:
            lb = length // max(byte_tolerance, 1)
            by_host_len[(host, cls, lb)].append({"target": target, "length": length, "classification": cls})

    clusters = []
    for (host, bucket), items in by_host_bucket.items():
        if len(items) >= 2:
            clusters.append({
                "host": host,
                "size": len(items),
                "byte_diff_range": byte_tolerance,
                "kind": "reason_byte_diff",
                "targets": [i["target"] for i in items][:20],
            })
    for (host, cls, lb), items in by_host_len.items():
        if len(items) >= 2:
            clusters.append({
                "host": host,
                "size": len(items),
                "byte_diff_range": byte_tolerance,
                "kind": "host_class_length",
                "classification": cls,
                "targets": [i["target"] for i in items][:20],
            })
    # Deduplicate cluster records by (host, kind, size, first target)
    seen = set()
    uniq = []
    for c in sorted(clusters, key=lambda c: c["size"], reverse=True):
        key = (c["host"], c.get("kind"), c["size"], tuple(c.get("targets") or [])[:3])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(c)
    return uniq


def build_metrics(results_dir: str) -> dict:
    engine_results, eng_status = load_engine_results(results_dir)
    sf, sf_status = load_smart_fuzzing_as_pseudo_engine(results_dir)
    if sf:
        engine_results = engine_results + [sf]

    per_engine = {}
    overall_counts = defaultdict(int)
    all_evidence_for_clustering = []

    for r in engine_results:
        counts = defaultdict(int)
        for e in r.get("evidence", []):
            counts[e.get("classification", "UNKNOWN")] += 1
            overall_counts[e.get("classification", "UNKNOWN")] += 1
        all_evidence_for_clustering.extend(r.get("evidence", []))

        per_engine[r["engine"]] = {
            "ran": r.get("ran", False),
            "error": r.get("error"),
            "candidates_generated": r.get("candidates_generated", 0),
            "evidence_count": len(r.get("evidence", [])),
            "classification_counts": dict(counts),
            "signal_precision": _signal_precision(counts),
            "duration_s": r.get("duration_s", 0.0),
        }

    clusters = detect_near_duplicate_clusters(all_evidence_for_clustering)
    total_signal = sum(overall_counts.get(c, 0) for c in (
        "LEAD", "HIGH_SIGNAL", "CONFIRMED", "INTERESTING",
        "AUTH_REQUIRED", "SERVER_ERROR", "REDIRECT"))

    integrity_issues = []
    if eng_status in ("malformed", "unexpected_type"):
        integrity_issues.append(f"engine_results:{eng_status}")
    if sf_status in ("malformed", "unexpected_type"):
        integrity_issues.append(f"response_diffs:{sf_status}")

    return {
        "engines": per_engine,
        "overall": {
            "total_candidates": sum(p["candidates_generated"] for p in per_engine.values()),
            "total_evidence": sum(p["evidence_count"] for p in per_engine.values()),
            "classification_counts": dict(overall_counts),
            "signal_precision": _signal_precision(overall_counts),
            "raw_signal_count": total_signal,
            "likely_duplicate_clusters": clusters,
            "effective_signal_count_after_clustering": max(
                0, total_signal - sum(c["size"] - 1 for c in clusters)
            ),
        },
        "input_integrity": {
            "engine_results": eng_status,
            "response_diffs": sf_status,
            "issues": integrity_issues,
            "trusted": len(integrity_issues) == 0,
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()

    metrics = build_metrics(args.results_dir)
    out_dir = os.path.join(args.results_dir, "detection")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "metrics.json")
    with open(out_path, "w") as f:
        json.dump(metrics, f, indent=2)

    o = metrics["overall"]
    integ = metrics.get("input_integrity") or {}
    mark = "⚠️" if not integ.get("trusted", True) else "✅"
    print(f"{mark} metrics.json written -> {out_path}")
    if integ.get("issues"):
        print(f"   input_integrity issues: {integ['issues']} — zero evidence may be untrusted")
    print(f"   signal precision: {o['signal_precision']} "
          f"({o['raw_signal_count']} raw signal / {o['total_evidence']} evidence)")
    if o["likely_duplicate_clusters"]:
        print(f"   ⚠️ {len(o['likely_duplicate_clusters'])} likely-duplicate cluster(s) found — "
              f"effective signal count after clustering: {o['effective_signal_count_after_clustering']} "
              f"(vs {o['raw_signal_count']} raw)")


if __name__ == "__main__":
    main()
