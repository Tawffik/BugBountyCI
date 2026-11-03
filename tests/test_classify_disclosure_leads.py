from pathlib import Path
import json, subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_cdn_vs_first_party_vs_third(tmp_path: Path):
    out = tmp_path / "info_disclosure"
    out.mkdir()
    (out / "backup_files.txt").write_text(
        "[BACKUP] https://res.cloudinary.com/cust/raw/x.zip\n"
        "[BACKUP] https://admin.cloudinary.com/backup.zip\n"
        "[BACKUP] https://vimeo.com/backup.zip\n"
    )
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/classify_disclosure_leads.py"),
         "--results-dir", str(tmp_path), "--target", "cloudinary.com"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    s = json.loads((out / "disclosure_lead_class.json").read_text())
    assert s["backup_cdn_public_assets"] >= 1
    assert s["backup_first_party"] >= 1
    assert s["backup_third_party"] >= 1
