import json
import subprocess
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import enforce_quality_gate as eq  # noqa: E402


def gate(tmp_path, phases):
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "quality_gate.json").write_text(json.dumps({"phases_checked": phases}))
    return tmp_path


def test_error_fails(tmp_path):
    rc, msgs = eq.check(gate(tmp_path, {"live_probe": "ERROR", "ssrf": "ok"}))
    assert rc == 1 and "live_probe" in msgs[0]


def test_lowercase_error_fails(tmp_path):
    assert eq.check(gate(tmp_path, {"port_scan": "error"}))[0] == 1


def test_partial_and_ok_pass(tmp_path):
    assert eq.check(gate(tmp_path, {"live_probe": "partial", "ssrf": "ok", "port_scan": None}))[0] == 0


def test_missing_file_does_not_fail(tmp_path):
    assert eq.check(tmp_path)[0] == 0


def test_bad_json_does_not_fail(tmp_path):
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "quality_gate.json").write_text("{nope")
    assert eq.check(tmp_path)[0] == 0


def test_cli_exit_code(tmp_path):
    gate(tmp_path, {"ssrf": "error"})
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "enforce_quality_gate.py"), "--results-dir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 1


def test_workflow_last_step_enforces_without_continue_on_error():
    data = yaml.safe_load((ROOT / ".github/workflows/zero-track-hunter.yml").read_text())
    last = data["jobs"]["full_scan"]["steps"][-1]
    assert "enforce_quality_gate.py" in last["run"]
    assert not last.get("continue-on-error")
    assert "cancelled" in str(last.get("if"))
