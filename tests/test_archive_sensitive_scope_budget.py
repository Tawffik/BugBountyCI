"""Archive sensitive: OOS matches must not starve in-scope candidates."""
import importlib.util
from pathlib import Path

def _load():
    path = Path(__file__).resolve().parents[1] / "scripts" / "run_archive_sensitive_probe.py"
    spec = importlib.util.spec_from_file_location("archive_sens", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def test_oos_does_not_zero_inscope(tmp_path, monkeypatch):
    mod = _load()
    urls = tmp_path / "urls"
    urls.mkdir()
    live = tmp_path / "live"
    live.mkdir()
    # Many OOS sensitive + one in-scope
    lines = [f"https://evil{i}.com/.env" for i in range(50)]
    lines.append("https://superdrug.com/.git/config")
    (urls / "waymore.txt").write_text("\n".join(lines) + "\n")
    (live / "hostname_targets.txt").write_text("superdrug.com\n")
    # no network: monkeypatch _fetch
    monkeypatch.setattr(mod, "_fetch", lambda u, timeout=12.0: {"status": 404, "body": "", "error": None})
    import sys
    monkeypatch.setattr(sys, "argv", [
        "x", "--results-dir", str(tmp_path), "--target", "superdrug.com", "--budget", "10",
    ])
    assert mod.main() == 0
    summary = __import__("json").loads((tmp_path / "info_disclosure" / "archive_sensitive_summary.json").read_text())
    assert summary["probed"] >= 1
    assert summary["candidates_considered"] >= 1
