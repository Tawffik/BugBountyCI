"""Every request carries the programme's user agent, or the run does not start.

A programme's terms name a literal user agent. Until 2026-12-16 the workflow's top-level `env` held a browser string,
so every tool that did not override it sent that instead - and the log showed the browser UA 84 times and the
programme's UA zero times on run 49649482239. A wasted run costs a night; a ban is permanent, which is why this is a
gate rather than a preference, and why the value is printed rather than assumed.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import scope_guard  # noqa: E402
import ua_coverage  # noqa: E402

AUTHORITY = """\
default_max_risk_tier: active_safe
programs:
- id: example
  approved: true
  live: true
  rate_limit_rps: 0.5
  required_headers:
  - 'User-Agent: BugBounty/42 (YWH)'
  - 'X-Research: yes'
  in_scope:
  - pattern: '*.example.com'
- id: plain
  approved: true
  live: true
  rate_limit_rps: 1
  required_headers:
  - 'X-Research: yes'
  in_scope:
  - pattern: '*.nouseragent.example'
"""

AUTHORITY_NO_UA = AUTHORITY


def _authority(tmp_path, text=AUTHORITY):
    p = tmp_path / "authority.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_the_user_agent_comes_from_the_programmes_own_terms(tmp_path):
    auth = _authority(tmp_path)
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "scope_guard.py"),
                        "--user-agent", "a.example.com", "--authority", str(auth)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "BugBounty/42 (YWH)", r.stdout


def test_a_programme_that_names_no_user_agent_refuses_rather_than_defaulting(tmp_path):
    auth = _authority(tmp_path, AUTHORITY_NO_UA)
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "scope_guard.py"),
                        "--user-agent", "x.nouseragent.example", "--authority", str(auth)],
                       capture_output=True, text=True)
    assert r.returncode == 1, r.stdout
    assert "REFUSED" in r.stderr and "User-Agent" in r.stderr, r.stderr


def test_the_wrappers_refuse_to_run_a_tool_with_no_user_agent(tmp_path):
    """The failure has to be a refusal, not a request with a default UA on it."""
    script = tmp_path / "run.sh"
    script.write_text(
        "set -u\n"
        f". {REPO / 'scripts' / 'pipeline_lib.sh'}\n"
        "httpx -silent -u https://example.com\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "SCAN_USER_AGENT"}
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
    assert r.returncode != 0, r.stdout
    assert "REFUSED" in r.stderr and "SCAN_USER_AGENT" in r.stderr, r.stderr


def test_the_wrappers_put_the_resolved_agent_on_the_command_line(tmp_path):
    """A stand-in `ffuf` earlier on PATH, so the test reads the argv the wrapper builds."""
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "ffuf").write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    (fake / "ffuf").chmod(0o755)
    script = tmp_path / "run.sh"
    script.write_text(
        "set -u\n"
        f". {REPO / 'scripts' / 'pipeline_lib.sh'}\n"
        "export SCAN_USER_AGENT='BugBounty/42 (YWH)'\n"
        "ffuf -u https://example.com -w w.txt\n", encoding="utf-8")
    env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}")
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert "User-Agent: BugBounty/42 (YWH)" in r.stdout, r.stdout


def test_a_call_site_that_passes_its_own_agent_does_not_get_a_second_header(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "ffuf").write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    (fake / "ffuf").chmod(0o755)
    script = tmp_path / "run.sh"
    script.write_text(
        "set -u\n"
        f". {REPO / 'scripts' / 'pipeline_lib.sh'}\n"
        "export SCAN_USER_AGENT='BugBounty/42 (YWH)'\n"
        "ffuf -u https://example.com -H 'User-Agent: its own'\n", encoding="utf-8")
    env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}")
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("User-Agent") == 1, r.stdout


def test_the_workflow_has_no_hardcoded_browser_user_agent_left():
    result = ua_coverage.audit(REPO / ".github" / "workflows" / "zero-track-hunter.yml",
                               REPO / "scripts" / "pipeline_lib.sh")
    assert not result["hardcoded_ua_lines"], result["hardcoded_ua_lines"]
    assert result["ok"], result["problems"]


def test_the_audit_fires_on_a_workflow_that_puts_a_browser_agent_in_env(tmp_path):
    """The check has to refuse something, or it is not known to be on."""
    wf = tmp_path / "wf.yml"
    wf.write_text(
        "env:\n"
        "  SCAN_USER_AGENT: \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126\"\n"
        "jobs:\n"
        "  a:\n"
        "    steps:\n"
        "      - name: scan\n"
        "        run: |\n"
        "          httpx -silent -u https://example.com\n", encoding="utf-8")
    result = ua_coverage.audit(wf, REPO / "scripts" / "pipeline_lib.sh")
    assert not result["ok"]
    assert result["hardcoded_ua_lines"]
    assert any("hardcoded browser user agent" in p for p in result["problems"])
    assert any("no step resolves the programme's user agent" in p for p in result["problems"])
    assert result["steps_without_lib"], "a step that invokes httpx without sourcing the lib must be named"
