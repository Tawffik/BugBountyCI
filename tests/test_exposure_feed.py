import json
from pathlib import Path
import subprocess, sys

def test_exposure_feed_builds_sensitive(tmp_path: Path):
    (tmp_path / "urls").mkdir()
    (tmp_path / "live").mkdir()
    (tmp_path / "js").mkdir()
    (tmp_path / "urls" / "all.txt").write_text(
        "https://app.example.com/.env\nhttps://app.example.com/page\nhttps://cdn.example.com/app.js\n"
    )
    (tmp_path / "live" / "hostname_targets.txt").write_text("app.example.com\n")
    (tmp_path / "js" / "files.txt").write_text("https://app.example.com/static/main.js\n")
    env = {**dict(**__import__("os").environ), "TARGET": "example.com"}
    r = subprocess.run(
        [sys.executable, "scripts/build_exposure_feed.py", "--results-dir", str(tmp_path), "--target", "example.com"],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr + r.stdout
    sens = (tmp_path / "urls" / "sensitive_files.txt").read_text()
    assert ".env" in sens
    meta = json.loads((tmp_path / "meta" / "exposure_feed.json").read_text())
    assert meta["sensitive_count"] >= 1
