"""An empty file is a measurement; a missing file is a hole. The lead stage called both "absent".

Run 49736963090 dispatched with information disclosure and source maps on. Both stages ran and wrote their files with
nothing in them - `info_disclosure/backup_files.txt` 0 bytes, `source_maps/found.txt` 0 bytes - and the lead stage
recorded every one as `absent`, so its summary read `sources_present: 0` and the run looked like one that never looked.
The stage's own docstring says "`nothing looked at` and `nothing found` are different numbers and only one of them is a
result". This is the test that keeps them apart.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import measure_funnel  # noqa: E402
import run_triage_prioritization as triage  # noqa: E402


def _run(tmp_path, *, write_empty: bool):
    rd = tmp_path / "results" / "run"
    (rd / "recon").mkdir(parents=True)
    (rd / "recon" / "S3-endpoints-2026-12-16.tsv").write_text(
        "endpoint\ttakes\treturns\tsource\nhttps://a.example/x\tnone\tnone\tkatana\n", encoding="utf-8")
    for rel in ("info_disclosure/backup_files.txt", "source_maps/found.txt"):
        p = rd / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if write_empty:
            p.write_text("", encoding="utf-8")
    triage.build(rd)
    return rd


def test_files_that_were_read_and_held_nothing_are_empty_not_absent(tmp_path):
    rd = _run(tmp_path, write_empty=True)
    summary = json.loads((rd / "triage" / "triage_summary.json").read_text())
    assert "info_disclosure/backup_files.txt" in summary["sources_empty"], summary["sources_empty"]
    assert "info_disclosure/backup_files.txt" not in summary["sources_absent"], summary["sources_absent"]
    assert summary["populations"]["sources_empty"] >= 2


def test_files_that_were_never_written_are_absent(tmp_path):
    rd = _run(tmp_path, write_empty=False)
    summary = json.loads((rd / "triage" / "triage_summary.json").read_text())
    assert "info_disclosure/backup_files.txt" in summary["sources_absent"], summary["sources_absent"]
    assert summary["sources_empty"] == []


def test_the_funnel_says_nothing_found_when_the_sources_were_read_and_empty(tmp_path):
    rd = _run(tmp_path, write_empty=True)
    out = measure_funnel.funnel_from_artifact(str(rd))
    kind = out["lead_stage"]["kind_of_zero"]
    assert kind.startswith("nothing found"), kind
    assert out["lead_stage"]["sources_empty"], out["lead_stage"]


def test_the_funnel_still_says_nothing_looked_at_when_nothing_was_written(tmp_path):
    rd = _run(tmp_path, write_empty=False)
    out = measure_funnel.funnel_from_artifact(str(rd))
    kind = out["lead_stage"]["kind_of_zero"]
    assert kind.startswith("nothing looked at"), kind
