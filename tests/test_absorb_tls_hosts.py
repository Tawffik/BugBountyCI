from pathlib import Path
import json, subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_absorb_nothing_new(tmp_path: Path):
    (tmp_path/"subdomains").mkdir(); (tmp_path/"live").mkdir()
    (tmp_path/"subdomains"/"tls_sans.txt").write_text("www.example.com\n")
    (tmp_path/"live"/"live.txt").write_text("https://www.example.com/\n")
    (tmp_path/"live"/"hostname_targets.txt").write_text("https://www.example.com/\n")
    r = subprocess.run([sys.executable, str(ROOT/"scripts/absorb_tls_hosts.py"),
        "--results-dir", str(tmp_path), "--target", "example.com"], capture_output=True, text=True)
    assert r.returncode == 0
    s = json.loads((tmp_path/"meta"/"tls_absorb_summary.json").read_text())
    assert s["mode"] == "nothing_new"

def test_absorb_appends_new_host(tmp_path: Path):
    (tmp_path/"subdomains").mkdir(); (tmp_path/"live").mkdir()
    (tmp_path/"subdomains"/"tls_sans.txt").write_text("api.example.com\n")
    (tmp_path/"live"/"live.txt").write_text("https://www.example.com/\n")
    (tmp_path/"live"/"hostname_targets.txt").write_text("https://www.example.com/\n")
    r = subprocess.run([sys.executable, str(ROOT/"scripts/absorb_tls_hosts.py"),
        "--results-dir", str(tmp_path), "--target", "example.com"], capture_output=True, text=True)
    assert r.returncode == 0
    live = (tmp_path/"live"/"live.txt").read_text()
    assert "api.example.com" in live
