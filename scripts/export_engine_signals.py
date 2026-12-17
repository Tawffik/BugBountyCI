#!/usr/bin/env python3
"""Export the detection engines' evidence as one JSONL line per item, so the lead stage can see it.

`detection/engine_results.json` is a list of per-engine results. On run 49923903214 it held 110 access-control items
(108 NOISE, 2 LEAD) and 60 ssrf items (31 NOISE, 29 LEAD), and the lead stage read neither file: 31 items the engine
called a lead were invisible to the ledger, which reported 0 leads and no reason for any of them.

The export does not re-classify. It carries the engine's own classification and reason beside the two responses that
produced them, and the lead stage decides - because the engine's `LEAD` is not always a lead: on that run the two
access-control leads were a 400 compared against a 403 (two rejections), and 29 of the 29 ssrf leads carried
"unstable across replay - NOT promoted" in the same record.

    python3 scripts/export_engine_signals.py --results-dir results/<run>
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ENGINES = ("access-control-v1", "ssrf-v1", "open-redirect-v1")


def _status(evidence: dict, which: str):
    """The two statuses that produced the differential, wherever that engine put them.

    access-control-v1 writes them as `metadata.baseline.status` and `details.mutation_response.status`; ssrf-v1
    writes `details.baseline_status` and `details.internal_status`. The first version of this exporter only knew the
    first shape, so 25 ssrf rows exported with both statuses null and the lead stage could not see that one of the
    two answers was a 429.
    """
    meta = (evidence.get("candidate") or {}).get("metadata") or {}
    details = evidence.get("details") or {}
    if which == "baseline":
        got = (meta.get("baseline") or {}).get("status")
        return got if got is not None else details.get("baseline_status")
    got = (details.get("mutation_response") or {}).get("status")
    return got if got is not None else details.get("internal_status")


def export(results_dir: Path) -> dict:
    rd = Path(results_dir)
    src = rd / "detection" / "engine_results.json"
    out = rd / "detection" / "engine_signals.jsonl"
    rows, engines = [], []
    if not src.is_file():
        return {"written": 0, "engines": [], "reason": "no detection/engine_results.json"}
    try:
        data = json.loads(src.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        return {"written": 0, "engines": [], "reason": f"unreadable engine_results.json: {exc}"}
    if isinstance(data, dict):
        data = [data]
    for engine_result in data:
        name = engine_result.get("engine") or "unknown"
        engines.append({"engine": name, "ran": bool(engine_result.get("ran")),
                        "candidates": engine_result.get("candidates_generated"),
                        "evidence": len(engine_result.get("evidence") or [])})
        for ev in (engine_result.get("evidence") or []):
            cand = ev.get("candidate") or {}
            url = cand.get("target") or ""
            rows.append({
                "engine": name,
                "class": {"access-control-v1": "access control", "ssrf-v1": "ssrf",
                          "open-redirect-v1": "open redirect"}.get(name, name),
                "url": url,
                "host": ev.get("normalized_hostname") or "",
                "engine_classification": ev.get("classification") or "",
                "reason": ev.get("reason") or "",
                "stable": ev.get("stable"),
                "baseline_status": _status(ev, "baseline"),
                "mutation_status": _status(ev, "mutation"),
                "scope_status": ev.get("scope_status") or "",
            })
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    return {"written": len(rows), "engines": engines, "path": str(out)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    a = ap.parse_args()
    r = export(Path(a.results_dir))
    if "reason" in r:
        print(f"engine_signals: nothing exported ({r['reason']})")
        return 0
    print(f"engine_signals written={r['written']} " +
          " ".join(f"{e['engine']}={e['evidence']}" for e in r["engines"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
