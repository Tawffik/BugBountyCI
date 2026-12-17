from pathlib import Path
import subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_harvest_from_priority_query_urls(tmp_path: Path):
    (tmp_path/"urls").mkdir(); (tmp_path/"targeted").mkdir()
    (tmp_path/"urls"/"priority_query_urls.txt").write_text(
        "https://ex.com/a?user_id=1&token=abc\nhttps://ex.com/b?file=x\n"
    )
    r = subprocess.run([sys.executable, str(ROOT/"scripts/passive_param_harvest.py"),
        "--results-dir", str(tmp_path), "--cap", "50"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    text = (tmp_path/"targeted"/"passive_params.txt").read_text()
    assert "user_id" in text and "token" in text
