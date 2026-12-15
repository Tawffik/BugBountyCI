"""The word a collector's outcome gets in the coverage record.

On 2026-12-15 run 49587074035 recorded `S3 | gau | ok | 0 | 0` while `meta/pipeline_health.md` said the same collector
was broken, because the providers held four records for the target and it returned none. The coverage record could not
tell "collected nothing" from "collected fine", which makes every count in it untrustworthy. These cases are the ones
that would have caught it.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import recon_stage as rs  # noqa: E402


def test_exit_zero_with_rows_is_ok():
    assert rs._status_for(0, True, produced=5, had_input=True) == "ok"


def test_exit_zero_with_no_rows_and_input_is_never_ok():
    # The defect: gau exited 0, printed nothing, and the record said ok.
    assert rs._status_for(0, True, produced=0, had_input=True) == "empty"


def test_exit_zero_with_no_rows_and_no_input_is_named_skipped():
    assert rs._status_for(0, True, produced=0, had_input=False) == "skipped"


def test_killed_at_its_cap_is_aborted():
    assert rs._status_for(124, False, produced=0, had_input=True) == "aborted"


def test_a_nonzero_exit_is_failed():
    assert rs._status_for(1, False, produced=3, had_input=True) == "failed"


def test_the_phase_is_never_green_when_a_collector_came_back_empty():
    # It must not be `ok` - and it must not be fatal either. `empty` is the estate's own word for "it ran correctly and
    # the target has nothing here"; treating it as an error is what killed run 49645843257 at step 16, so 76 steps never
    # ran and the run reported nothing about a target on which it had already found 107 hosts and 64 live services.
    sources = [{"source": "gau", "status": "empty", "count": 0}]
    status, code = rs._phase_verdict(sources)
    assert status == "degraded", "a collector that had input and returned nothing must not leave the phase green"
    assert code == 0, "and it must not stop the run"


def test_a_failed_collector_still_stops_the_run():
    sources = [{"source": "gau", "status": "failed", "count": 0}]
    assert rs._phase_verdict(sources) == ("error", 1)


def test_the_phase_is_ok_when_every_collector_produced():
    sources = [{"source": "gau", "status": "ok", "count": 4}]
    status, code = rs._phase_verdict(sources)
    assert (status, code) == ("ok", 0)
