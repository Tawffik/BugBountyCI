#!/usr/bin/env python3
"""A stage without its key must say BLOCKED_BY_ENVIRONMENT, not 0.

On run 49539146847 the ASN/CIDR stage had no PDCP_API_KEY, wrote a reason file no row
read, and printed `0` in the funnel. A missing key and a target with no ASN ranges
produced the same number. This pins the state that separates them.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import write_asn_discovery_phase as asn  # noqa: E402


def _run(tmp_path: Path, monkeypatch, reason: str | None, key: str | None) -> dict:
    rd = tmp_path / "results" / "1-1"
    (rd / "subdomains").mkdir(parents=True)
    (rd / "meta").mkdir(parents=True)
    (rd / "subdomains" / "asn_ips.txt").write_text("", encoding="utf-8")
    if reason is not None:
        (rd / "meta" / "asn_skipped_reason.txt").write_text(reason, encoding="utf-8")
    if key is None:
        monkeypatch.delenv("PDCP_API_KEY", raising=False)
    else:
        monkeypatch.setenv("PDCP_API_KEY", key)
    monkeypatch.setattr(sys, "argv", ["write_asn_discovery_phase.py", "--results-dir", str(rd)])
    assert asn.main() == 0
    return json.loads((rd / "meta" / "phases" / "asn_discovery.json").read_text())


def test_missing_key_is_blocked_by_environment_not_empty(tmp_path, monkeypatch):
    rec = _run(
        tmp_path,
        monkeypatch,
        reason="PDCP_API_KEY not set - asnmap requires a free ProjectDiscovery Cloud account",
        key=None,
    )
    assert rec["status"] == "blocked_by_environment"
    assert "PDCP_API_KEY" in rec["detail"]


def test_a_target_with_no_asn_is_empty_not_blocked_by_environment(tmp_path, monkeypatch):
    rec = _run(
        tmp_path,
        monkeypatch,
        reason="asnmap produced zero output across 3 attempts with no error logged",
        key="present-key",
    )
    assert rec["status"] == "empty"


def test_asnmap_output_is_ok(tmp_path, monkeypatch):
    rd = tmp_path / "results" / "1-1"
    (rd / "subdomains").mkdir(parents=True)
    (rd / "meta").mkdir(parents=True)
    (rd / "subdomains" / "asn_cidrs.txt").write_text("203.0.113.0/24\n", encoding="utf-8")
    (rd / "subdomains" / "asn_ips.txt").write_text("", encoding="utf-8")
    monkeypatch.setenv("PDCP_API_KEY", "present-key")
    monkeypatch.setattr(sys, "argv", ["write_asn_discovery_phase.py", "--results-dir", str(rd)])
    assert asn.main() == 0
    rec = json.loads((rd / "meta" / "phases" / "asn_discovery.json").read_text())
    assert rec["status"] == "ok"
    assert rec["counts"]["asn_cidrs"] == 1
