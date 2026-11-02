#!/usr/bin/env python3
"""IPs from recon → tlsx SAN/CN → optional dnsx/httpx-ready hostnames.

Discover hostnames certificates claim; do not treat as vulnerabilities.
Soft-fail friendly. Caps budget.

Outputs:
  subdomains/tls_sans.txt
  meta/tls_san_summary.json
  meta/phases/tls_san.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9*-]+(?:\.[A-Za-z0-9-]+)*\.?$")
DEFAULT_IP_CAP = int(os.environ.get("TLS_SAN_IP_CAP") or "40")
DEFAULT_TIMEOUT = int(os.environ.get("TLS_SAN_TIMEOUT_SEC") or "90")


def collect_ips(rd: Path, cap: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    candidates: list[str] = []
    # Prefer live-adjacent / ports hosts
    ports = rd / "live" / "ports.txt"
    if ports.is_file():
        for line in ports.read_text(errors="replace").splitlines():
            host = line.strip().split(":")[0]
            if IP_RE.match(host):
                candidates.append(host)
    for rel in (
        "subdomains/asn_ips_priority.txt",
        "subdomains/asn_ips.txt",
        "subdomains/resolved.txt",
    ):
        p = rd / rel
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines():
            tok = line.strip().split()[0] if line.strip() else ""
            # dnsx style "host [ip]" or pure ip
            for part in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line):
                candidates.append(part)
            if IP_RE.match(tok):
                candidates.append(tok)
    for ip in candidates:
        if ip in seen:
            continue
        seen.add(ip)
        out.append(ip)
        if len(out) >= cap:
            break
    return out


def run_tlsx(ips: list[str], timeout: int) -> list[str]:
    tlsx = shutil.which("tlsx")
    if not tlsx or not ips:
        return []
    hosts: list[str] = []
    with subprocess.Popen(
        [tlsx, "-san", "-cn", "-silent", "-resp-only", "-c", "20"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    ) as proc:
        try:
            stdout, _ = proc.communicate("\n".join(ips) + "\n", timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, _ = proc.communicate()
    for line in (stdout or "").splitlines():
        h = line.strip().lower().rstrip(".")
        if not h or h.startswith("*"):
            # wildcard — keep apex-ish suffix if *.x.y
            if h.startswith("*."):
                h = h[2:]
            else:
                continue
        if IP_RE.match(h):
            continue
        if HOST_RE.match(h) or (h.count(".") >= 1 and " " not in h):
            hosts.append(h)
    return list(dict.fromkeys(hosts))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--ip-cap", type=int, default=DEFAULT_IP_CAP)
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    (rd / "subdomains").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    ips = collect_ips(rd, args.ip_cap)
    mode = "skipped"
    hosts: list[str] = []
    if not ips:
        mode = "empty_ips"
    elif not shutil.which("tlsx"):
        mode = "tlsx_missing"
    else:
        mode = "tlsx"
        hosts = run_tlsx(ips, args.timeout)
        # scope filter if target provided
        td = (args.target or "").lower().strip(".")
        if td:
            hosts = [h for h in hosts if h == td or h.endswith("." + td)]
    outp = rd / "subdomains" / "tls_sans.txt"
    outp.write_text("\n".join(hosts) + ("\n" if hosts else ""), encoding="utf-8")
    # merge into all_subs if present (dedupe append)
    all_subs = rd / "subdomains" / "all_subs.txt"
    if hosts and all_subs.is_file():
        existing = set(x.strip().lower() for x in all_subs.read_text(errors="replace").splitlines() if x.strip())
        new = [h for h in hosts if h not in existing]
        if new:
            with all_subs.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(new) + "\n")
    summary = {
        "schema": "bugbountyci.tls_san_summary.v1",
        "mode": mode,
        "ips_considered": len(ips),
        "hosts_extracted": len(hosts),
        "elapsed_sec": round(time.time() - t0, 1),
        "note": "Certificate SAN/CN hostnames — LEAD inventory only; soft-fail if tlsx missing",
    }
    (rd / "meta" / "tls_san_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    status = "ok" if hosts else ("EMPTY" if ips and mode == "tlsx" else "NOT_RUN" if mode in ("tlsx_missing", "empty_ips") else "ok")
    if mode == "tlsx_missing":
        status = "NOT_RUN"
    (rd / "meta" / "phases" / "tls_san.json").write_text(
        json.dumps({"phase": "tls_san", "status": status, "detail": f"mode={mode} hosts={len(hosts)} ips={len(ips)}"}, indent=2)
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
