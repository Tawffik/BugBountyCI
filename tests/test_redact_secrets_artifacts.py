from pathlib import Path
import subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_redact_akia(tmp_path: Path):
    (tmp_path / "source_maps").mkdir()
    f = tmp_path / "source_maps" / "secrets.txt"
    f.write_text("found AKIAIOSFODNN7EXAMPLE token\n")
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/redact_secrets_artifacts.py"), "--results-dir", str(tmp_path)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    text = f.read_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "REDACTED" in text
