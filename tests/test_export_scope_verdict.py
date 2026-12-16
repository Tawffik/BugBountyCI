"""A refused run must not leave an artifact a lane can read as work done.

Run 49734662723 on 2026-12-16: the scope step refused (`no programme named`), every recon stage was skipped, and the
export steps - all `if: always()` - still wrote a professional report, a triage and an agent handoff naming the target,
with `assets=0 leads=0 refused=0`. The job log said BROKEN; the artifact said nothing. A lane opening
`agent-handoff/<target>` read a handoff.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import export_agent_handoff as eh  # noqa: E402


def test_a_refused_scope_is_not_authorised_and_says_so():
    block = eh.scope_verdict_block("refused", "no programme named", "doctolib", "doctolib.fr")
    assert block["authorised"] is False
    assert block["verdict"] == "refused"
    assert block["reason"] == "no programme named"
    assert "may not be read as work done" in block["note"]


def test_an_ok_scope_carries_what_it_was_authorised_by():
    block = eh.scope_verdict_block("ok", "authorised: 87 scope entries for aswatson", "aswatson", "www.marionnaud.fr")
    assert block["authorised"] is True
    assert "87 scope entries" in block["reason"]
    assert block["programme"] == "aswatson"


def test_an_absent_verdict_is_not_a_pass():
    # Unknown must never read as authorised: the default before the caller says anything is "we do not know".
    assert eh.scope_verdict_block("", "", "p", "t")["authorised"] is False
    assert eh.scope_verdict_block("unknown", "", "p", "t")["authorised"] is False


def test_a_run_with_no_verdict_refuses_the_handoff_and_writes_the_refusal(tmp_path):
    """The block above says a refused verdict is not authorised; this runs the exporter to prove it refuses.

    The export step is `continue-on-error`, so a wrong exit code there is invisible in the run. The file the next lane
    opens is what carries the verdict, and the one thing that must never be in it is a handoff.json.
    """
    import json
    import subprocess

    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    results = tmp_path / "results" / "1-1"
    results.mkdir(parents=True)
    scope = tmp_path / "scope.txt"
    scope.write_text("doctolib.fr\n", encoding="utf-8")
    out = tmp_path / "handoff"

    cp = subprocess.run(
        [sys.executable, os.path.join(repo, "scripts", "export_agent_handoff.py"),
         "--results", str(results), "--target", "doctolib.fr", "--out", str(out),
         "--scope-file", str(scope), "--program", "doctolib"],
        capture_output=True, text=True)

    assert cp.returncode == 1, "the exporter must refuse with exit 1, got %d: %s" % (cp.returncode, cp.stdout[-500:])
    assert (out / "scope-verdict.json").exists(), "no scope-verdict.json: the refusal is not readable as a file"
    verdict = json.loads((out / "scope-verdict.json").read_text(encoding="utf-8"))
    assert verdict["verdict"] == "unknown" and verdict["authorised"] is False, verdict
    assert (out / "REFUSED.md").exists(), "no REFUSED.md: a lane opening the directory reads nothing"
    assert "No handoff: this run was not authorised" in (out / "REFUSED.md").read_text(encoding="utf-8")
    assert not (out / "handoff.json").exists(), "a refused run shipped a handoff.json"
