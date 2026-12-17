"""Both engines' evidence shapes have to survive the export, or the lead stage cannot see the statuses.

access-control-v1 writes `metadata.baseline.status` and `details.mutation_response.status`; ssrf-v1 writes
`details.baseline_status` and `details.internal_status`. The first exporter knew only the first shape and exported 25
ssrf rows with both statuses null, which hid the fact that one answer was a 429.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import export_engine_signals as ex  # noqa: E402


def _run(tmp_path, payload):
    rd = tmp_path / "results" / "run"
    (rd / "detection").mkdir(parents=True)
    (rd / "detection" / "engine_results.json").write_text(json.dumps(payload), encoding="utf-8")
    return ex.export(rd), rd


def test_both_status_shapes_are_exported(tmp_path):
    payload = [
        {"engine": "access-control-v1", "ran": True, "candidates_generated": 2, "evidence": [
            {"candidate": {"target": "https://a.example//..%2f", "metadata": {"baseline": {"status": 403}}},
             "classification": "LEAD", "reason": "r", "stable": True,
             "details": {"mutation_response": {"status": 400}}, "normalized_hostname": "a.example"}]},
        {"engine": "ssrf-v1", "ran": True, "candidates_generated": 1, "evidence": [
            {"candidate": {"target": "https://a.example/?u={PAYLOAD}"}, "classification": "LEAD", "reason": "r",
             "stable": True, "details": {"baseline_status": 403, "internal_status": 429},
             "normalized_hostname": "a.example"}]},
    ]
    out, rd = _run(tmp_path, payload)
    assert out["written"] == 2
    rows = [json.loads(l) for l in (rd / "detection" / "engine_signals.jsonl").read_text().splitlines()]
    acc = [r for r in rows if r["class"] == "access control"][0]
    ssrf = [r for r in rows if r["class"] == "ssrf"][0]
    assert (acc["baseline_status"], acc["mutation_status"]) == (403, 400)
    assert (ssrf["baseline_status"], ssrf["mutation_status"]) == (403, 429), ssrf
