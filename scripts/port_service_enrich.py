#!/usr/bin/env python3
"""Naabu open ports → light service analysis (nmap -sV when available).

Complements fast discovery with version/product hints. Soft-fail friendly.
Never marks findings CONFIRMED — LEAD / inventory only.

Outputs:
  live/services.jsonl
  meta/port_service_summary.json
  meta/phases/port_service.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

DEFAULT_PAIR_CAP = int(os.environ.get("PORT_SERVICE_PAIR_CAP") or "60")
DEFAULT_TIMEOUT = int(os.environ.get("PORT_SERVICE_TIMEOUT_SEC") or "120")


def load_pairs(ports_file: Path, cap: int) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    if not ports_file.is_file():
        return pairs
    for line in ports_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        host, _, port = line.rpartition(":")
        host, port = host.strip(), port.strip()
        if not host or not port.isdigit():
            continue
        key = f"{host}:{port}"
        if key in seen:
            continue
        seen.add(key)
        pairs.append((host, port))
        if len(pairs) >= cap:
            break
    return pairs


def group_by_host(pairs: list[tuple[str, str]]) -> dict[str, list[str]]:
    g: dict[str, list[str]] = {}
    for h, p in pairs:
        g.setdefault(h, []).append(p)
    return g


def run_nmap(host: str, ports: list[str], timeout: int) -> list[dict]:
    """Connect scan + version on known open ports only."""
    nmap = shutil.which("nmap")
    if not nmap:
        return []
    port_arg = ",".join(ports)
    # -sT connect (no root), -sV version, -Pn skip ping, --open only open
    cmd = [
        nmap,
        "-sT",
        "-sV",
        "-Pn",
        "-T3",
        "--open",
        "-p",
        port_arg,
        host,
        "-oG",
        "-",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(15, timeout),
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return []
    out: list[dict] = []
    for line in (proc.stdout or "").splitlines():
        # Host: 1.2.3.4 ()  Status: Up
        # Ports: 443/open/tcp//ssl|http//nginx/
        if "Ports:" not in line:
            continue
        m = re.search(r"Host:\s+(\S+)", line)
        host_ip = m.group(1) if m else host
        ports_part = line.split("Ports:", 1)[-1]
        for chunk in ports_part.split(","):
            chunk = chunk.strip()
            if not chunk or "/open/" not in chunk:
                continue
            parts = chunk.split("/")
            # port/state/proto/owner/service/sunRPC/version
            if len(parts) < 5:
                continue
            port, state, proto = parts[0], parts[1], parts[2]
            service = parts[4] if len(parts) > 4 else ""
            version = parts[6] if len(parts) > 6 else ""
            # greppable sometimes: port/state/proto//service//version/
            if len(parts) >= 7 and not version:
                version = "/".join(p for p in parts[5:] if p)
            out.append(
                {
                    "schema": "bugbountyci.port_service.v1",
                    "host": host_ip,
                    "port": port,
                    "proto": proto,
                    "state": state,
                    "service": service or "unknown",
                    "product_version": (version or "").strip(" /"),
                    "source": "nmap-sV",
                    "disposition": "LEAD",
                    "note": "Service fingerprint only — not a vulnerability",
                }
            )
    return out


def fallback_from_ports(pairs: list[tuple[str, str]]) -> list[dict]:
    """When nmap missing: inventory rows without version."""
    return [
        {
            "schema": "bugbountyci.port_service.v1",
            "host": h,
            "port": p,
            "proto": "tcp",
            "state": "open",
            "service": "unknown",
            "product_version": "",
            "source": "naabu-only",
            "disposition": "INVENTORY",
            "note": "nmap not available — open port from naabu only",
        }
        for h, p in pairs
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--cap", type=int, default=DEFAULT_PAIR_CAP)
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    live = rd / "live"
    meta = rd / "meta"
    phases = meta / "phases"
    live.mkdir(parents=True, exist_ok=True)
    phases.mkdir(parents=True, exist_ok=True)

    pairs = load_pairs(live / "ports.txt", args.cap)
    rows: list[dict] = []
    mode = "skipped"
    t0 = time.time()

    if not pairs:
        mode = "empty_ports"
    elif shutil.which("nmap"):
        mode = "nmap"
        budget = float(args.timeout)
        for host, ports in group_by_host(pairs).items():
            if time.time() - t0 > budget:
                mode = "nmap_partial"
                break
            remain = max(10, int(budget - (time.time() - t0)))
            rows.extend(run_nmap(host, ports, remain))
        if not rows:
            # nmap failed entirely — still record naabu opens as inventory
            rows = fallback_from_ports(pairs)
            mode = "nmap_empty_fallback"
    else:
        mode = "naabu_only"
        rows = fallback_from_ports(pairs)

    out_jsonl = live / "services.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Interesting services for human review (not CONFIRMED)
    interesting = {
        "http",
        "ssl",
        "https",
        "http-proxy",
        "ssh",
        "ftp",
        "smtp",
        "mysql",
        "ms-wbt-server",
        "rdp",
        "microsoft-ds",
        "redis",
        "mongodb",
        "docker",
        "kubernetes",
        "sip",
        "vnc",
    }
    leads = [
        r
        for r in rows
        if (r.get("service") or "").lower().split()[0:1]
        and any(x in (r.get("service") or "").lower() for x in interesting)
        or (r.get("port") not in ("80", "443") and r.get("source") == "nmap-sV")
    ]

    summary = {
        "schema": "bugbountyci.port_service_summary.v1",
        "mode": mode,
        "pairs_considered": len(pairs),
        "service_rows": len(rows),
        "interesting_leads": len(leads),
        "elapsed_sec": round(time.time() - t0, 1),
        "note": "Naabu discovers open ports; this layer adds service/version when nmap exists. LEAD only.",
    }
    (meta / "port_service_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    phase_status = "ok" if rows else ("EMPTY" if pairs else "NOT_RUN")
    if mode == "nmap_partial":
        phase_status = "PARTIAL"
    (phases / "port_service.json").write_text(
        json.dumps(
            {
                "phase": "port_service",
                "status": phase_status,
                "detail": f"mode={mode} rows={len(rows)} pairs={len(pairs)}",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
