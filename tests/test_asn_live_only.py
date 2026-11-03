from pathlib import Path
import subprocess, sys, json, os
ROOT = Path(__file__).resolve().parents[1]

def test_asn_promotes_only_live(tmp_path: Path):
    sub = tmp_path / "subdomains"; live = tmp_path / "live"
    sub.mkdir(); live.mkdir()
    (sub / "asn_ips.txt").write_text("1.1.1.1\n2.2.2.2\n3.3.3.3\n")
    (live / "live.txt").write_text("https://1.1.1.1/\n")
    env = os.environ.copy()
    env.pop("ASN_PROMOTE_SLASH24", None)
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/asn_priority_select.py"),
         "--results-dir", str(tmp_path), "--cap", "50"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, r.stderr
    prom = (sub / "asn_ips_priority.txt").read_text().strip().splitlines()
    assert prom == ["1.1.1.1"]
    stats = json.loads((tmp_path / "meta" / "asn_priority_stats.json").read_text())
    assert stats["promote_mode"] == "live_only"
