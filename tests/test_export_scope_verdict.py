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
