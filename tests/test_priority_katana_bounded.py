from pathlib import Path
import subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_priority_katana_skips_without_tool(tmp_path: Path):
    (tmp_path/"urls").mkdir()
    (tmp_path/"urls"/"priority_high.txt").write_text("https://a.example.com/x\n")
    r = subprocess.run([sys.executable, str(ROOT/"scripts/priority_katana_bounded.py"),
        "--results-dir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0
