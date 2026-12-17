"""The phases column counts what the exporter writes, and says "not recorded" when nothing did.

Run 50057082301's artifact printed `"phases": 0` beside 36 phase records. The cause was exact: this reader asked for
`meta["phases"]`, and `scripts/export_agent_handoff.py` writes `phase_health` and `x.phase_health_raw` instead, so the
key was always absent and `or {}` made the absence a zero. A key no producer writes is not a measurement.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import handoff_index  # noqa: E402


def _handoff(tmp_path, run_meta):
    d = tmp_path / "agent-handoff" / "example.com"
    d.mkdir(parents=True)
    (d / "run_meta.json").write_text(json.dumps(run_meta), encoding="utf-8")
    (d / "assets.jsonl").write_text('{"a": 1}\n', encoding="utf-8")
    (d / "leads.jsonl").write_text("", encoding="utf-8")
    (d / "evidence.json").write_text("[]", encoding="utf-8")
    return str(d)


def test_phases_are_counted_from_phase_health_when_no_producer_wrote_phases(tmp_path):
    h = _handoff(tmp_path, {"run_id": "r1", "phase_health": {"subdomain_enum": "ok", "url_collection": "ok",
                                                             "nuclei": "empty"}})
    row = handoff_index.summarise(h, "example.com", "http://run")
    assert row["phases"] == 3, row
    assert row["assets"] == 1 and row["leads"] == 0 and row["evidence"] == 0


def test_the_raw_health_key_is_the_second_place_the_exporter_writes_it(tmp_path):
    h = _handoff(tmp_path, {"run_id": "r2", "x": {"phase_health_raw": {"a": "ok", "b": "error"}}})
    assert handoff_index.summarise(h, "example.com", "")["phases"] == 2


def test_a_handoff_that_recorded_no_phase_at_all_is_none_and_not_zero(tmp_path):
    h = _handoff(tmp_path, {"run_id": "r3"})
    row = handoff_index.summarise(h, "example.com", "")
    assert row["phases"] is None, row
    assert "not recorded" in handoff_index.render_markdown(row)
