#!/usr/bin/env python3
"""Run the three primitive rigs and fail when a rig only ever fires.

A probe that fires on the vulnerable build and on the hardened one is measuring itself. `--check` is the gate: it
exits non-zero unless every rig fires on the vulnerable twin and stays silent on the hardened one, and it also fails
when a hardened twin refuses for no visible reason - a 404 from a broken server is not a falsified finding.

    python3 scripts/primitives/run_rigs.py --check
    python3 scripts/primitives/run_rigs.py --md docs/RIGS.md --json /tmp/rigs.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kit  # noqa: E402


def evaluate(result: dict) -> tuple:
    """The discrimination check, as a pure function so a test can hand it a rig that lies."""
    problems = []
    for rig in result.get("rigs", []):
        name = rig.get("primitive", "?")
        rows = rig.get("rows", {})
        vuln = (rows.get("vulnerable") or {}).get("fires")
        hard = (rows.get("hardened") or {}).get("fires")
        if vuln is None or hard is None:
            problems.append(f"{name}: a rig that did not run both twins is not evidence")
        elif not vuln:
            problems.append(f"{name}: the probe did not fire on the vulnerable twin, so it measures nothing")
        elif hard:
            problems.append(f"{name}: the probe fired on the hardened twin, so it measures the probe")
        refusal = rig.get("hardened_refusal") or ""
        if hard is False and not refusal:
            problems.append(f"{name}: the hardened twin refused without saying how, which a broken server also does")
    return (not problems), problems


def _refusal_note(rig: dict) -> str:
    """What the hardened twin said, so 'it did not fire' is a refusal and not a crash."""
    rows = rig.get("rows", {})
    name = rig.get("primitive")
    if name == "second_identity":
        code = (rows.get("hardened", {}).get("cross_account", {}).get("response", {}) or {}).get("status")
        return f"cross-account request answered {code}" if code else ""
    if name == "multipart_sender":
        up = (rows.get("hardened", {}).get("upload", {}).get("response", {}) or {}).get("status")
        fetch = (rows.get("hardened", {}).get("fetch_back", {}).get("response", {}) or {}).get("status")
        return f"upload answered {up}, fetch-back answered {fetch}" if up or fetch else ""
    if name == "concurrent_sender":
        accepted = rows.get("hardened", {}).get("accepted")
        sent = rows.get("hardened", {}).get("sent")
        return f"{accepted} of {sent} claims accepted" if accepted is not None else ""
    return ""


def render_md(result: dict) -> str:
    lines = ["# The three primitives, each against a vulnerable and a hardened twin", "",
             "Instrument: `scripts/primitives/kit.py`, stdlib only, bound to 127.0.0.1 on an ephemeral port.",
             "Every rig prints both request/response pairs; the hardened twin is the falsifier.", "",
             "| primitive | vulnerable twin | hardened twin | discriminates |", "| --- | --- | --- | --- |"]
    for rig in result["rigs"]:
        v = rig["rows"]["vulnerable"]
        h = rig["rows"]["hardened"]
        if rig["primitive"] == "second_identity":
            vrow = f"alice's session read bob's invoice: {v['cross_account']['response']['status']} {v['cross_account']['response']['body'][:60]}"
            hrow = f"same request: {h['cross_account']['response']['status']} {h['cross_account']['response']['body'][:40]} (own object still {h['own_object']['response']['status']})"
        elif rig["primitive"] == "multipart_sender":
            vrow = f"upload {v['upload']['response']['status']}, fetch-back {v['fetch_back']['response']['status']} {v['fetch_back']['response']['content_type']}, marker present"
            hrow = f"upload {h['upload']['response']['status']}, fetch-back {h['fetch_back']['response']['status']} (nothing stored)"
        else:
            vrow = f"{v['accepted']} of {v['sent']} claims accepted"
            hrow = f"{h['accepted']} of {h['sent']} claims accepted"
        lines.append(f"| `{rig['primitive']}` | {vrow} | {hrow} | {'yes' if rig['discriminates'] else 'NO'} |")
    lines += ["", f"{result['discriminating']} of {result['rigs_total']} rigs discriminate.", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--md")
    ap.add_argument("--check", action="store_true", help="exit 1 unless every rig discriminates")
    a = ap.parse_args()
    result = kit.run_all()
    for rig in result["rigs"]:
        rig["hardened_refusal"] = _refusal_note(rig)
    ok, problems = evaluate(result)
    if a.json:
        Path(a.json).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if a.md:
        Path(a.md).write_text(render_md(result), encoding="utf-8")
    for rig in result["rigs"]:
        print(f"{rig['primitive']}: vulnerable_fires={rig['rows']['vulnerable']['fires']} "
              f"hardened_fires={rig['rows']['hardened']['fires']} discriminates={rig['discriminates']} "
              f"({rig['hardened_refusal']})")
    print(f"discriminating={result['discriminating']}/{result['rigs_total']}")
    for p in problems:
        print(f"FAIL {p}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
