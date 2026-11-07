import json
from pathlib import Path
from pipeline.detection.smart_403_engine import collect_blocked_urls

def test_collect_from_engine_results(tmp_path):
    det = tmp_path / "detection"
    det.mkdir()
    payload = [{
        "engine": "access-control",
        "evidence": [{
            "classification": "LEAD",
            "candidate": {"target": "https://superdrug.com/admin", "engine": "access-control", "metadata": {}},
            "reason": "test",
            "details": {"baseline_status": 403},
        }]
    }]
    (det / "engine_results.json").write_text(json.dumps(payload))
    found = collect_blocked_urls(str(tmp_path), "superdrug.com", 12)
    assert any("superdrug.com" in u for u in found)
