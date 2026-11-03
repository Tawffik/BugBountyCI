from pathlib import Path
import subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_prefers_in_scope_priority_api_host(tmp_path: Path):
    (tmp_path/"urls").mkdir(); (tmp_path/"live").mkdir()
    (tmp_path/"urls"/"priority_api.txt").write_text(
        "https://api.example.com/v1\nhttps://vimeo.com/api/v2/video\n"
    )
    (tmp_path/"live"/"hostname_targets.txt").write_text("https://www.example.com/\n")
    out = tmp_path/"hosts.txt"
    r = subprocess.run(
        [sys.executable, str(ROOT/"scripts/build_fuzz_host_list.py"),
         "--results-dir", str(tmp_path), "--out", str(out),
         "--target", "example.com", "--cap", "10"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    text = out.read_text()
    assert "api.example.com" in text
    assert "vimeo.com" not in text
    assert text.splitlines()[0].startswith("https://api.example.com")
