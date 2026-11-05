import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from classify_info_disclosure_body import classify_fixed_path_body
from run_derived_disclosure_probes import MISCONFIG_PATHS, candidates_from_misconfig_hosts

def test_git_config_nuclei_style():
    r = classify_fixed_path_body("/.git/config", "[core]\n\trepositoryformatversion = 0\n")
    assert r["is_content_supported"]
    r2 = classify_fixed_path_body("/.git/config", "<html><body>hi</body></html>")
    assert not r2["is_content_supported"]

def test_actuator_env_property_sources():
    r = classify_fixed_path_body("/actuator/env", '{"propertySources":[{"name":"systemEnvironment"}]}')
    assert r["is_content_supported"]

def test_source_map_json():
    r = classify_fixed_path_body("/app.js.map", '{"version":3,"sources":["a.ts"],"mappings":"AAAA"}')
    assert r["is_content_supported"]

def test_off_by_slash_paths_present():
    assert "/static../.git/config" in MISCONFIG_PATHS
    assert "/actuator/heapdump" in MISCONFIG_PATHS
    assert "/docker-compose.yml" in MISCONFIG_PATHS

def test_misconfig_hosts_include_off_by_slash(tmp_path: Path):
    live = tmp_path / "live"
    live.mkdir()
    (live / "hostname_targets.txt").write_text("api.example.com\n")
    cands = candidates_from_misconfig_hosts(tmp_path, cap=80)
    urls = [u for u, _ in cands]
    assert any("/static../.git/config" in u for u in urls)
    assert any("/.env" in u for u in urls)
