from pathlib import Path
import json, subprocess, sys, os
ROOT = Path(__file__).resolve().parents[1]

def test_wolf_offline_when_dir_missing(tmp_path: Path):
    sf = tmp_path / "smart-fuzzing"
    sf.mkdir()
    profile = sf / "target_profile.json"
    profile.write_text(json.dumps({"technologies": [], "api_present": False}))
    r = subprocess.run(
        [sys.executable, str(ROOT/"pipeline/smart-fuzzing/wolf_selector.py"),
         "--wolf-dir", str(tmp_path/"no_wolf"),
         "--target-profile", str(profile),
         "--results-dir", str(tmp_path),
         "--mode", "light"],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    assert r.returncode == 0, r.stderr + r.stdout
    st = json.loads((sf/"wolf_status.json").read_text())
    assert st["status"] in ("WOLF_OFFLINE_FALLBACK", "WOLF_UNAVAILABLE")
    if st["status"] == "WOLF_OFFLINE_FALLBACK":
        assert (sf/"wolf_selected.txt").stat().st_size > 0
