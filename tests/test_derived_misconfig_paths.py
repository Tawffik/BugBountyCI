import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_derived_disclosure_probes import candidates_from_misconfig_hosts, MISCONFIG_PATHS

def test_misconfig_candidates_from_live_hosts(tmp_path: Path):
    live = tmp_path / "live"
    live.mkdir()
    (live / "hostname_targets.txt").write_text("app.example.com\napi.example.com\n")
    cands = candidates_from_misconfig_hosts(tmp_path, cap=20)
    assert len(cands) == 20
    assert any("/.env" in u for u, _ in cands)
    assert any("app.example.com" in u for u, _ in cands)
    assert len(MISCONFIG_PATHS) >= 20
