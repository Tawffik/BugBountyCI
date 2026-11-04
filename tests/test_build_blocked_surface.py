from pathlib import Path
import json, subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_blocked_from_tech_jsonl(tmp_path: Path):
    live = tmp_path / "live"
    live.mkdir()
    (live / "tech.json").write_text(
        json.dumps({"url": "https://ex.com/admin", "status_code": 403}) + "\n"
        + json.dumps({"url": "https://ex.com/", "status_code": 200}) + "\n"
    )
    import os
    env = {**os.environ, "TARGET": "ex.com"}
    r = subprocess.run([sys.executable, str(ROOT/"scripts/build_blocked_surface.py"),
        "--results-dir", str(tmp_path)], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    rows = [json.loads(x) for x in (live/"blocked_surface.jsonl").read_text().splitlines() if x.strip()]
    assert any(r["status"] == 403 for r in rows)
