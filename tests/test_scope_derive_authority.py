"""The scope derivation has to read the authority where it lives, and fail closed where it does not.

`scripts/scope_derive.py` resolved the authority as `../scope/authoritative_scope.yaml` inside the
tree - a path no checkout has, because the scope records are data and live outside the repository
behind BB_SCOPE_DATA. The workflow's point-of-write step calls this script, so the only way a run
ever got past it was with a copy of the authority dropped into the tree, which is the thing the
one-authority rule forbids.
"""
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "scope_derive.py"

AUTHORITY = """version: 1
programs:
  - id: demo
    live: true
    approved_by: the programme's own published scope
    checked: 2026-12-15
    source: https://example/scope
    rate_limit_rps: 1
    required_headers:
      - User-Agent: bounty-recon/1.0 (researcher; scope-read)
    in_scope:
      - pattern: "*.demo.example"
        note: wildcard row
      - pattern: demo.example
        note: apex row
    excluded:
      - pattern: secret.demo.example
        note: named out of scope
"""


def data_dir(tmp_path):
    d = tmp_path / "scope"
    d.mkdir()
    (d / "authoritative_scope.yaml").write_text(AUTHORITY)
    return d


def run(args, scope_dir):
    env = dict(os.environ)
    env.pop("BB_SCOPE_DATA", None)
    if scope_dir is not None:
        env["BB_SCOPE_DATA"] = str(scope_dir)
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env)


def test_it_reads_the_authority_from_bb_scope_data(tmp_path):
    proc = run(["--host", "demo.example"], data_dir(tmp_path))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "*.demo.example" in proc.stdout
    assert "demo.example" in proc.stdout


def test_without_bb_scope_data_it_fails_closed_with_no_patterns(tmp_path):
    proc = run(["--host", "demo.example"], None)
    assert proc.returncode != 0
    assert "*.demo.example" not in proc.stdout
    assert "BB_SCOPE_DATA" in (proc.stdout + proc.stderr)


def test_the_filter_drops_an_excluded_host_and_says_so(tmp_path):
    proc = subprocess.run([sys.executable, str(SCRIPT), "--filter"], input="ok.demo.example\nsecret.demo.example\n",
                          capture_output=True, text=True,
                          env=dict(os.environ, BB_SCOPE_DATA=str(data_dir(tmp_path))))
    assert proc.returncode == 0
    assert proc.stdout.strip() == "ok.demo.example"
    assert "scope_drop secret.demo.example" in proc.stderr
