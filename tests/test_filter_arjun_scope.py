from pathlib import Path
import subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_filter_drops_oos(tmp_path: Path):
    src = tmp_path / "src.txt"
    dst = tmp_path / "dst.txt"
    src.write_text(
        "https://api.cloudinary.com/\nhttps://vimeo.com/\nhttps://evil.com/\n"
    )
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/filter_arjun_targets.py"),
         "--src", str(src), "--dst", str(dst), "--cap", "10",
         "--target", "cloudinary.com"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    text = dst.read_text()
    assert "api.cloudinary.com" in text
    assert "vimeo.com" not in text
    assert "evil.com" not in text

def test_filter_without_target_keeps_all_hosts(tmp_path: Path):
    """Legacy: no --target means no scope filter (call sites always pass target)."""
    src = tmp_path / "src.txt"
    dst = tmp_path / "dst.txt"
    src.write_text("https://a.com/\nhttps://b.com/\n")
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/filter_arjun_targets.py"),
         "--src", str(src), "--dst", str(dst), "--cap", "10"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "a.com" in dst.read_text() and "b.com" in dst.read_text()
