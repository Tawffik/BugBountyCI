import json
import subprocess
import sys
from pathlib import Path

def test_lanes(tmp_path):
    (tmp_path / "urls").mkdir()
    (tmp_path / "urls" / "katana.txt").write_text("https://t.test/now\nhttps://t.test/api/v1\n")
    (tmp_path / "urls" / "waymore.txt").write_text(
        "https://t.test/old-admin\nhttps://t.test/api/v1\nhttps://t.test/backup.zip\n"
    )
    (tmp_path / "meta").mkdir()
    script = Path(__file__).resolve().parents[1] / "scripts" / "tag_url_surface_lanes.py"
    r = subprocess.run([sys.executable, str(script), "--results-dir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    meta = json.loads((tmp_path / "meta" / "url_surface_lanes.json").read_text())
    assert meta["only_historical"] >= 1
    assert meta["overlap"] >= 1

def test_cloud_hints(tmp_path):
    (tmp_path / "urls").mkdir()
    (tmp_path / "urls" / "all.txt").write_text(
        "https://mybucket.s3.amazonaws.com/x\nhttps://x.firebaseio.com/\nhttps://acct.blob.core.windows.net/c\n"
    )
    (tmp_path / "live").mkdir()
    (tmp_path / "meta").mkdir()
    script = Path(__file__).resolve().parents[1] / "scripts" / "extract_cloud_hints_from_urls.py"
    r = subprocess.run([sys.executable, str(script), "--results-dir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + r.stdout
    hints = (tmp_path / "live" / "cloud_url_hints.txt").read_text()
    assert "s3" in hints or "firebase" in hints
