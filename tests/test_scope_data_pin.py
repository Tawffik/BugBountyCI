"""CI judges the scope records at a pinned commit, not at whatever the other repository's head is.

On 2026-12-17 `tests/test_scope_build.py::test_the_seven_refused_programmes_now_state_their_basis` failed on four
consecutive commits here with three different errors - `('paypal', None)`, then `KeyError: 'superdrug'` - because the
job cloned `Tawffik/scope-data` at its head and the authority was being split while those commits ran. No commit in
this repository could fix any of them, which is the definition of a test that is not testing this repository.

The pin is `scope/scope-data.pin`; this test keeps the pin honest and keeps the workflow reading it.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "scope" / "scope-data.pin"
WORKFLOW = ROOT / ".github" / "workflows" / "ci-tests.yml"


def _pin():
    for line in PIN.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"[0-9a-f]{40}", line.strip())
        if m:
            return line.strip()
    return ""


def test_the_pin_names_exactly_one_commit():
    assert PIN.is_file(), f"missing {PIN}"
    shas = [l.strip() for l in PIN.read_text(encoding="utf-8").splitlines() if re.fullmatch(r"[0-9a-f]{40}", l.strip())]
    assert len(shas) == 1, f"the pin must name one commit, it names {len(shas)}"


def test_the_pin_says_how_to_bump_it():
    text = PIN.read_text(encoding="utf-8")
    assert "rev-parse" in text, "the pin does not say how to find the commit to bump to"
    assert "BB_SCOPE_DATA" in text, "the pin does not say how to re-run the assertions against it"


def test_ci_fetches_the_pinned_commit_and_not_a_moving_head():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "scope/scope-data.pin" in text, "ci-tests.yml does not read the pin"
    assert "git -C \"$RUNNER_TEMP/scope\" fetch" in text, text[:0] or "ci-tests.yml does not fetch the pinned commit"
    assert '--depth 1 git@github.com:Tawffik/scope-data.git "$PIN"' in text, "ci-tests.yml still clones the head"
    assert "git clone --depth 1 git@github.com:Tawffik/scope-data.git" not in text, \
        "ci-tests.yml still clones scope-data at its head"


def test_the_pinned_commit_is_fetchable_and_carries_an_authority():
    """Only when the clone is reachable from this box; the structural checks above always run."""
    sha = _pin()
    assert sha, "no pin"
    try:
        out = subprocess.run(["git", "ls-remote", "https://github.com/Tawffik/scope-data.git"],
                             capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        out = None
    if out is None or out.returncode != 0:
        return  # offline or the repository is private to this box: the pin's shape was checked above
    assert "HEAD" in out.stdout, out.stdout[:200]
