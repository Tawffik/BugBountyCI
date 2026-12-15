#!/usr/bin/env python3
"""RRP-3: Funnel gate summary — do not read empty findings as "target is secure".

Writes:
  triage/GATE_0.md
  meta/funnel_gate.json

Verdicts:
  FUNNEL_OK   — DNS/live/URLs look usable enough for downstream review
  PARTIAL     — some signal, some stages missing or thin
  STARVED     — upstream empty while a precursor had data (classic uro wipe)
  ERROR       — critical phase error or DNS failure signal
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

SCHEMA = "bugbountyci.funnel_gate.v1"

# The files this gate reads. A file that never appeared is not a zero: it is the gate
# unable to see its subject, and the two must not print the same word. Measured on
# 2026-12-16: an absent live/live.txt and a present-but-empty one produced identical
# counts and identical state words ("no live hosts"), so a stage that never wrote its
# output was reported as a target with no live hosts.
PRIMARY_INPUTS = (
    "subdomains/all_subs.txt",
    "subdomains/resolved.txt",
    "live/live.txt",
    "urls/all.txt",
)
CORE_INPUTS = PRIMARY_INPUTS + (
    "urls/wayback.txt",
    "urls/gau.txt",
    "js/files.txt",
)
CRITICAL_PHASES = ("live_probe", "url_collection")


def _count_lines(path: Path) -> int | None:
    """None when the file is not there. 0 when it is there and empty."""
    if not path.is_file():
        return None
    try:
        return sum(1 for _ in path.open(errors="ignore") if _.strip())
    except OSError:
        return None


def _file_bytes(path: Path) -> int | None:
    if not path.is_file():
        return None
    try:
        return path.stat().st_size
    except OSError:
        return None


def _n(value) -> int:
    """A count for a table, never a claim about whether it was measured."""
    return 0 if value is None else int(value)


def _read_phase(results: Path, name: str) -> dict[str, Any] | None:
    p = results / "meta" / "phases" / f"{name}.json"
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return {"status": "error", "detail": "malformed phase file"}


def _phase_bad(ph: dict[str, Any] | None) -> bool:
    if not ph:
        return False
    st = str(ph.get("status") or "").lower()
    return st in {"error", "partial"}


def build(results_dir: Path) -> dict[str, Any]:
    raw = {rel: _count_lines(results_dir / rel) for rel in CORE_INPUTS}
    inputs = {rel: ("absent" if raw[rel] is None else "present") for rel in CORE_INPUTS}
    absent = [rel for rel in CORE_INPUTS if raw[rel] is None]
    primary_absent = [rel for rel in PRIMARY_INPUTS if raw[rel] is None]

    resolved = raw["subdomains/resolved.txt"]
    all_subs = raw["subdomains/all_subs.txt"]
    live_txt = raw["live/live.txt"]
    hostname_targets = _count_lines(results_dir / "live" / "hostname_targets.txt")
    urls_all_lines = raw["urls/all.txt"]
    urls_all_bytes = _file_bytes(results_dir / "urls" / "all.txt")
    wayback_lines = raw["urls/wayback.txt"]
    gau_lines = raw["urls/gau.txt"]
    js_files = raw["js/files.txt"]
    secrets_high = _count_lines(results_dir / "js" / "secrets_high.txt")
    ports_txt = _count_lines(results_dir / "live" / "ports.txt")
    fuel_403 = _count_lines(results_dir / "fuel" / "403.txt")
    fuel_sensitive = _count_lines(results_dir / "fuel" / "sensitive_paths.txt")
    fuel_leads = 0
    clp = results_dir / "fuel" / "content_leads.jsonl"
    if clp.is_file():
        fuel_leads = sum(1 for ln in clp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
    fuel_cfg = 0
    cap = results_dir / "fuel" / "config_apis.jsonl"
    if cap.is_file():
        fuel_cfg = sum(1 for ln in cap.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
    smart_403_endpoints = 0
    s403 = results_dir / "detection" / "smart_403_summary.json"
    if s403.is_file():
        try:
            import json as _json
            sj = _json.loads(s403.read_text(encoding="utf-8", errors="replace"))
            st = sj.get("stats") or {}
            smart_403_endpoints = int(st.get("endpoints_selected") or sj.get("findings") or 0)
        except Exception:
            smart_403_endpoints = 0
    priority_high = _n(_count_lines(results_dir / "urls" / "priority_high.txt"))
    priority_inventory = _n(_count_lines(results_dir / "urls" / "priority_inventory.txt"))
    asn_cidrs = _n(_count_lines(results_dir / "subdomains" / "asn_cidrs.txt"))
    asn_ips_file = _n(_count_lines(results_dir / "subdomains" / "asn_ips.txt"))

    # Resource caps: inventory vs promoted (do NOT treat lower live as ASN failure)
    caps: dict[str, Any] = {}
    caps_path = results_dir / "meta" / "resource_caps.json"
    if caps_path.is_file():
        try:
            caps = json.loads(caps_path.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(caps, dict):
                caps = {}
        except (OSError, json.JSONDecodeError, ValueError):
            caps = {}
    asn_ips_available = int(caps.get("asn_ips_available") or asn_ips_file or 0)
    asn_ips_promoted = int(caps.get("asn_ips_promoted") or 0)
    asn_port_cap = caps.get("asn_port_ip_cap")
    ip_live_cap = caps.get("ip_live_cap")
    naabu_cap = caps.get("naabu_ip_cap")

    phases = {
        "live_probe": _read_phase(results_dir, "live_probe"),
        "url_collection": _read_phase(results_dir, "url_collection"),
        "information_disclosure": _read_phase(results_dir, "information_disclosure"),
        "dns": _read_phase(results_dir, "dns"),
        "asn_discovery": _read_phase(results_dir, "asn_discovery"),
        "port_scan": _read_phase(results_dir, "port_scan"),
    }
    phases_absent = [name for name in CRITICAL_PHASES if phases.get(name) is None]

    dns_failed_flag = (results_dir / "meta" / "DNS_FAILED").is_file()
    skip_heavy = (results_dir / "meta" / "SKIP_HEAVY_SCAN").is_file()

    reasons: list[str] = []
    verdict = "FUNNEL_OK"

    if dns_failed_flag or (_n(all_subs) > 0 and _n(resolved) == 0):
        verdict = "ERROR"
        reasons.append(
            f"DNS starved or DNS_FAILED (all_subs={all_subs}, resolved={resolved})"
        )

    if _phase_bad(phases.get("live_probe")) or _phase_bad(phases.get("url_collection")):
        if verdict != "ERROR":
            verdict = "ERROR"
        reasons.append("critical phase status error/partial (live_probe or url_collection)")

    # A phase file that never appeared is not a clean phase. Before 2026-12-16
    # _phase_bad(None) returned False, so the two phases this gate calls critical
    # could both be missing and the gate still said FUNNEL_OK.
    if phases_absent and verdict == "FUNNEL_OK":
        verdict = "PARTIAL"
        reasons.append(
            "critical phase never reported: " + ", ".join(phases_absent)
            + " — the stage did not write a status, so this is not a clean phase"
        )

    if absent:
        reasons.append(
            f"{len(absent)} of {len(CORE_INPUTS)} core inputs never appeared ("
            + ", ".join(absent)
            + ") — those rows read 'not measured', not 'none found'"
        )
    if primary_absent and verdict == "FUNNEL_OK":
        verdict = "PARTIAL"

    # Classic Superdrug #14 pattern: passive URLs exist, merged all.txt empty
    precursor_urls = _n(wayback_lines) + _n(gau_lines)
    if precursor_urls > 0 and _n(urls_all_lines) == 0 and _n(urls_all_bytes) == 0:
        verdict = "STARVED"
        reasons.append(
            f"urls/all.txt empty while wayback+gau={precursor_urls} "
            "(possible merge/uro wipe — downstream JS/secrets starved)"
        )

    if _n(live_txt) == 0 and _n(all_subs) > 0 and verdict == "FUNNEL_OK":
        verdict = "STARVED"
        reasons.append(f"no live hosts while all_subs={all_subs}")

    if skip_heavy:
        if verdict == "FUNNEL_OK":
            verdict = "PARTIAL"
        reasons.append("SKIP_HEAVY_SCAN set — heavy stages intentionally skipped")

    if verdict == "FUNNEL_OK" and (_n(live_txt) == 0 or _n(urls_all_lines) == 0):
        verdict = "PARTIAL"
        reasons.append(
            f"thin surface (live={_n(live_txt)}, urls_all={_n(urls_all_lines)}) — "
            "do not treat empty findings as full coverage"
        )

    if (results_dir / "meta" / "github_exposure_rate_limited").is_file():
        reasons.append(
            "GitHub code search hit provider RATE_LIMIT — empty github leads ≠ missing code exposure"
        )
    if (
        asn_ips_available > 0
        and asn_ips_promoted >= 0
        and asn_ips_available > max(asn_ips_promoted, 1) * 2
    ):
        reasons.append(
            f"ASN inventory {asn_ips_available} IPs → promoted {asn_ips_promoted} under caps "
            f"(asn_port_ip_cap={asn_port_cap}, ip_live_cap={ip_live_cap}) — expected, not ASN failure"
        )


    iq = None
    iq_path = results_dir / "meta" / "integration_quality.json"
    if iq_path.is_file():
        try:
            iq = json.loads(iq_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError, ValueError):
            iq = None
    if isinstance(iq, dict) and str(iq.get("verdict") or "").upper() == "FAIL":
        reasons.append(
            "integration_quality=FAIL — priority/filter Q-bar failed (see meta/integration_quality.json)"
        )
        if verdict == "FUNNEL_OK":
            verdict = "PARTIAL"
    elif priority_high > 0 and _n(urls_all_lines) > 100 and priority_high >= int(_n(urls_all_lines) * 0.9):
        reasons.append(
            f"priority_high ({priority_high}) ≈ urls/all ({urls_all_lines}) — filter may be too permissive"
        )

    if not reasons and verdict == "FUNNEL_OK":
        reasons.append("DNS/live/URL counts look usable for operator review")

    ar_msg = {
        "FUNNEL_OK": "القمع شغال بما يكفي للمراجعة — فاضي بعدها مش معناه تلقائي إن الهدف آمن 100%.",
        "PARTIAL": "تغطية جزئية — راجع GATE قبل ما تقول الهدف نظيف.",
        "STARVED": "المدخلات اتجوّعت (مثل URLs/live) — النتائج الفاضية مش دليل أمان.",
        "ERROR": "فشل في طبقة أساسية (DNS/phase) — لا تقرأ التقرير كـ clean target.",
    }.get(verdict, "")

    return {
        "schema": SCHEMA,
        "verdict": verdict,
        "reasons": reasons,
        "operator_ar": ar_msg,
        "operator_en": (
            "Empty findings must not be reported as a secure target when "
            f"verdict is {verdict}."
        ),
        "inputs": inputs,
        "inputs_absent": absent,
        "phases_absent": phases_absent,
        "counts": {
            "all_subs": _n(all_subs),
            "resolved": _n(resolved),
            "live_txt": _n(live_txt),
            "hostname_targets": _n(hostname_targets),
            "urls_all_lines": _n(urls_all_lines),
            "urls_all_bytes": _n(urls_all_bytes),
            "wayback_lines": _n(wayback_lines),
            "gau_lines": _n(gau_lines),
            "js_files": _n(js_files),
            "secrets_high": _n(secrets_high),
            "ports_txt": _n(ports_txt),
        "fuel_403": _n(fuel_403),
        "fuel_content_leads": fuel_leads,
        "fuel_config_apis": fuel_cfg,
        "fuel_sensitive": _n(fuel_sensitive),
        "smart_403_endpoints": smart_403_endpoints,
            "priority_high": priority_high,
            "priority_inventory": priority_inventory,
            "asn_cidrs": asn_cidrs,
            "asn_ips_file": _n(asn_ips_file),
            "asn_ips_available": asn_ips_available,
            "asn_ips_promoted": asn_ips_promoted,
            "asn_port_ip_cap": asn_port_cap,
            "ip_live_cap": ip_live_cap,
            "naabu_ip_cap": naabu_cap,
        },
        "resource_caps": caps,
        "asn_note": (
            "ASN/CIDR inventory is intentionally larger than promoted live/ports. "
            "Lower live counts vs old runs usually mean resource_caps, not a failed asnmap."
        ),
        "flags": {
            "dns_failed": dns_failed_flag,
            "skip_heavy_scan": skip_heavy,
        },
        "phases_seen": {
            k: (v or {}).get("status") for k, v in phases.items() if v is not None
        },
    }


def _state(value, zero_word: str, nonzero_word: str, measured: bool = True) -> str:
    """The word that says what a number is. A count with no state is read as progress.

    measured=False means the file this row counts was never written. It says so, rather
    than printing the zero word, because "none found" and "not looked at" are different
    facts and only one of them is a result.
    """
    if not measured:
        return "not measured - file absent"
    try:
        n = int(value)
    except (TypeError, ValueError):
        return "not measured"
    return nonzero_word if n > 0 else zero_word


def render_md(report: dict[str, Any]) -> str:
    c = report["counts"]
    measured = {k: (v != "absent") for k, v in (report.get("inputs") or {}).items()}
    lines = [
        "# GATE_0 — Funnel integrity",
        "",
        f"**Verdict:** `{report['verdict']}`  ",
        "",
        f"{report.get('operator_ar', '')}",
        "",
        f"_{report.get('operator_en', '')}_",
        "",
        "## Counts",
        "",
        "Every row carries what the number is as well as the number: a bare count is read as progress by "
        "anyone in a hurry, and 15,356 URLs that nobody fetched is not the same fact as 15,356 URLs read.",
        "",
        f"| Metric | Value | State |",
        f"|--------|------:|-------|",
        f"| all_subs | {c['all_subs']} | {_state(c['all_subs'], 'none collected', 'collected, not resolved', measured['subdomains/all_subs.txt'])} |",
        f"| resolved | {c['resolved']} | {_state(c['resolved'], 'none resolved', 'resolved', measured['subdomains/resolved.txt'])} |",
        f"| live.txt | {c['live_txt']} | {_state(c['live_txt'], 'no live hosts', 'live hosts recorded', measured['live/live.txt'])} |",
        f"| hostname_targets | {c['hostname_targets']} | {_state(c['hostname_targets'], 'no targets', 'targets recorded')} |",
        f"| urls/all.txt lines | {c['urls_all_lines']} | {_state(c['urls_all_lines'], 'none collected', 'collected, not fetched', measured['urls/all.txt'])} |",
        f"| urls/all.txt bytes | {c['urls_all_bytes']} | {_state(c['urls_all_bytes'], 'empty file', 'written, not fetched', measured['urls/all.txt'])} |",
        f"| wayback lines | {c['wayback_lines']} | {_state(c['wayback_lines'], 'none returned', 'historical, not fetched', measured['urls/wayback.txt'])} |",
        f"| gau lines | {c['gau_lines']} | {_state(c['gau_lines'], 'none returned', 'historical, not fetched', measured['urls/gau.txt'])} |",
        f"| js/files | {c['js_files']} | {_state(c['js_files'], 'none found', 'listed, not read', measured['js/files.txt'])} |",
        f"| secrets_high | {c['secrets_high']} | {_state(c['secrets_high'], 'none found', 'found')} |",
        f"| ports.txt | {c.get('ports_txt', 0)} | {_state(c.get('ports_txt', 0), 'none open', 'open ports recorded')} |",
        f"| fuel 403 | {c.get('fuel_403', 0)} | {_state(c.get('fuel_403', 0), 'none', 'recorded')} |",
        f"| fuel content_leads | {c.get('fuel_content_leads', 0)} | {_state(c.get('fuel_content_leads', 0), 'none', 'recorded')} |",
        f"| fuel config_apis | {c.get('fuel_config_apis', 0)} | {_state(c.get('fuel_config_apis', 0), 'none', 'recorded')} |",
        f"| smart_403 endpoints | {c.get('smart_403_endpoints', 0)} | {_state(c.get('smart_403_endpoints', 0), 'none', 'recorded')} |",
        f"| priority_high | {c.get('priority_high', 0)} | {_state(c.get('priority_high', 0), 'none', 'ranked, not tested')} |",
        f"| priority_inventory | {c.get('priority_inventory', 0)} | {_state(c.get('priority_inventory', 0), 'none', 'ranked, not tested')} |",
        "",
        "## ASN / CIDR vs caps (not a failure if inventory >> live)",
        "",
        f"| Metric | Value |",
        f"|--------|------:|",
        f"| asn_cidrs | {c.get('asn_cidrs', 0)} |",
        f"| asn_ips (file) | {c.get('asn_ips_file', 0)} |",
        f"| asn_ips_available | {c.get('asn_ips_available', 0)} |",
        f"| asn_ips_promoted | {c.get('asn_ips_promoted', 0)} |",
        f"| asn_port_ip_cap | {c.get('asn_port_ip_cap', '—')} |",
        f"| ip_live_cap | {c.get('ip_live_cap', '—')} |",
        f"| naabu_ip_cap | {c.get('naabu_ip_cap', '—')} |",
        "",
        f"_{report.get('asn_note', '')}_",
        "",
        "## Reasons",
        "",
    ]
    for r in report.get("reasons") or []:
        lines.append(f"- {r}")
    absent = report.get("inputs_absent") or []
    if absent:
        lines += [
            "",
            "## Not measured",
            "",
            "These files were never written, so the rows above that count them are holes in this",
            "gate's view rather than readings of a quiet target:",
            "",
        ]
        for rel in absent:
            lines.append(f"- `{rel}` — absent")
    if report.get("phases_absent"):
        lines += ["", "## Phases that never reported", ""]
        for name in report["phases_absent"]:
            lines.append(f"- `{name}` — no status file")
    lines += ["", "## Flags", ""]
    for k, v in (report.get("flags") or {}).items():
        lines.append(f"- `{k}`: `{v}`")
    if report.get("phases_seen"):
        lines += ["", "## Phases seen", ""]
        for k, v in report["phases_seen"].items():
            lines.append(f"- `{k}`: `{v}`")
    lines += [
        "",
        "## Operator next",
        "",
        "- `triage/DISCLOSURE_DESK.md` — information-disclosure family rollup",
        "- `triage/SECRETS_REVIEW.md` / `triage/EXPOSURE_QUEUE.md`",
        "- `detection/hunter_queue.md`",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--out-dir", default="")
    args = ap.parse_args()
    results = Path(args.results_dir)
    triage = Path(args.out_dir) if args.out_dir else results / "triage"
    meta = results / "meta"
    triage.mkdir(parents=True, exist_ok=True)
    meta.mkdir(parents=True, exist_ok=True)

    report = build(results)
    (meta / "funnel_gate.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (triage / "GATE_0.md").write_text(render_md(report), encoding="utf-8")
    print(json.dumps({"verdict": report["verdict"], "out": str(triage / "GATE_0.md")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
