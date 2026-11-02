from pathlib import Path
import json, subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_q2_fail_when_all_high(tmp_path: Path):
    (tmp_path/"meta").mkdir(); (tmp_path/"live").mkdir()
    (tmp_path/"meta"/"url_filter_stats.json").write_text(json.dumps({
        "unique_urls_scanned": 100, "priority_high": 100, "priority_inventory": 0
    }))
    r = subprocess.run([sys.executable, str(ROOT/"scripts/integration_quality_check.py"),
        "--results-dir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0
    rep = json.loads((tmp_path/"meta"/"integration_quality.json").read_text())
    assert rep["verdict"] == "FAIL"
