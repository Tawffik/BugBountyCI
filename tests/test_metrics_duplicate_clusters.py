import json
from pathlib import Path
from pipeline.detection.metrics_builder import build_metrics


def test_duplicate_classifications_form_clusters(tmp_path):
    rd = tmp_path
    (rd / "detection").mkdir()
    (rd / "smart-fuzzing").mkdir()
    diffs = [
        {"url": f"https://a.example.com/p{i}", "status": 200, "length": 1200, "classification": "DUPLICATE", "reason": ""}
        for i in range(5)
    ]
    (rd / "smart-fuzzing" / "response_diffs.json").write_text(json.dumps(diffs))
    (rd / "detection" / "engine_results.json").write_text("[]")
    m = build_metrics(str(rd))
    clusters = m["overall"]["likely_duplicate_clusters"]
    assert clusters, "expected host_class_length clusters for DUPLICATE rows"
    assert m["overall"]["classification_counts"].get("DUPLICATE") == 5
