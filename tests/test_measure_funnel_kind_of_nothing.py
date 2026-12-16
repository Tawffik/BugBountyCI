"""The instrument that reports a funnel must say which kind of nothing it measured.

Run 49703413629's lead stage considered 301 endpoints, refused all 301 for `no_signal`, and reported
`sources_present: 0` with `sources_absent` naming every source it wanted. That is a measurement of the dispatch, not of
the target, and the difference has to travel with the number rather than living in a chat message.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import measure_funnel  # noqa: E402


def _results(tmp_path, **summary):
    r = tmp_path / "results" / "run"
    (r / "triage").mkdir(parents=True)
    base = {"considered": 301, "leads": 0, "refused_by_reason": {"no_signal": 301},
            "populations": {"endpoints": 301, "signal_lines": 0, "sources_present": 0},
            "sources_absent": ["cors/vulnerable.txt", "source_maps/found.txt"]}
    base.update(summary)
    (r / "triage" / "triage_summary.json").write_text(json.dumps(base), encoding="utf-8")
    return r


def test_no_signal_sources_is_nothing_looked_at(tmp_path):
    out = measure_funnel.funnel_from_artifact(str(_results(tmp_path)))
    stage = out["lead_stage"]
    assert stage["kind_of_zero"].startswith("nothing looked at"), stage["kind_of_zero"]
    assert "dispatch" in stage["kind_of_zero"]
    assert "source_maps/found.txt" in stage["sources_absent"]


def test_signal_read_and_no_rule_fired_is_nothing_found(tmp_path):
    out = measure_funnel.funnel_from_artifact(str(
        _results(tmp_path, populations={"endpoints": 301, "signal_lines": 12, "sources_present": 3})))
    assert out["lead_stage"]["kind_of_zero"].startswith("nothing found"), out["lead_stage"]["kind_of_zero"]


def test_no_endpoints_is_not_a_verdict_on_the_target(tmp_path):
    out = measure_funnel.funnel_from_artifact(str(
        _results(tmp_path, considered=0, populations={"endpoints": 0, "signal_lines": 0, "sources_present": 0})))
    assert out["lead_stage"]["kind_of_zero"].startswith("nothing to look at"), out["lead_stage"]["kind_of_zero"]


def test_a_lead_is_reported_as_a_lead(tmp_path):
    out = measure_funnel.funnel_from_artifact(str(
        _results(tmp_path, leads=2, populations={"endpoints": 301, "signal_lines": 4, "sources_present": 1})))
    assert out["lead_stage"]["kind_of_zero"].startswith("2 lead(s)"), out["lead_stage"]["kind_of_zero"]
