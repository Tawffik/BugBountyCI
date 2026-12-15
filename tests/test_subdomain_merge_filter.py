#!/usr/bin/env python3
"""The passive-source merge filter must not kill the DNS stage on a no-match.

On run 49539146847 the Subdomain Enumeration step exited 1 nine milliseconds after
"Merging passive sources..." and never reached dnsx. The pipeline is
`cat | tr | sed | grep | tr | sort` under GitHub's default `bash -eo pipefail`, and
`grep` exits 1 when nothing matches - which is the ordinary result for a lab or an IP
target. subdomains/resolved.txt was empty, meta/phases/dns_resolve.json never appeared,
and the funnel reported the silence as the target's fault.

These tests run the real block from the workflow, extracted rather than copied, under
the same shell options the runner uses.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "zero-track-hunter.yml"
STEP_ID = "s_subdomain_enumeration"


def merge_block() -> str:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for job in (doc.get("jobs") or {}).values():
        for step in (job or {}).get("steps") or []:
            if step.get("id") == STEP_ID:
                run = step.get("run") or ""
                start = run.index('echo "🔄 Merging passive sources..."')
                end = run.index("RAW_SUBS_COUNT=")
                return run[start:end]
    raise AssertionError(f"{STEP_ID} not found in the workflow")


def run_block(tmp_path: Path, sources: dict[str, str], path_prefix: str | None = None):
    rd = tmp_path / "results" / "1-1"
    (rd / "subdomains").mkdir(parents=True)
    (rd / "logs").mkdir(parents=True)
    (rd / ".tmp").mkdir(parents=True)
    for name, body in sources.items():
        (rd / "subdomains" / name).write_text(body, encoding="utf-8")
    env = dict(os.environ)
    env["PATH"] = f"{path_prefix}:{env['PATH']}" if path_prefix else env["PATH"]
    script = (
        "set -eo pipefail\n"
        f'RD="{rd}"\n'
        'TARGET="127.0.0.1"\n'
        + merge_block()
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env), rd


def test_no_match_is_not_a_failure(tmp_path):
    proc, rd = run_block(tmp_path, {"subfinder.txt": "", "crtsh.txt": ""})
    assert proc.returncode == 0, proc.stderr
    assert (rd / ".tmp" / "raw_subs.txt").exists()
    assert "grep exit 1" in proc.stdout
    assert "passive-source filter failed" not in proc.stdout


def test_a_matching_candidate_passes_through(tmp_path):
    proc, rd = run_block(tmp_path, {"crtsh.txt": "api.127.0.0.1\n"})
    assert proc.returncode == 0, proc.stderr
    assert (rd / ".tmp" / "raw_subs.txt").read_text().strip() == "api.127.0.0.1"


def test_a_broken_filter_is_named_and_does_not_kill_the_step(tmp_path):
    """Exit 2 is a broken grep, and it must be louder than a no-match - but the step
    still has to reach its phase writer, or the failure vanishes with it."""
    shim = tmp_path / "shim"
    shim.mkdir()
    broken = shim / "grep"
    broken.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
    broken.chmod(0o755)
    proc, rd = run_block(tmp_path, {"crtsh.txt": "api.127.0.0.1\n"}, path_prefix=str(shim))
    assert proc.returncode == 0, proc.stderr
    assert "passive-source filter failed with exit 2" in proc.stdout
    failures = (rd / "logs" / "phase_failures.txt").read_text()
    assert "subdomain_filter: passive-source filter exit 2" in failures
