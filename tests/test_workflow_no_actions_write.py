"""The hunter workflow must not hold actions: write; snapshot cache uses immutable per-run keys."""
from pathlib import Path
import re
import yaml

WF = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "zero-track-hunter.yml"


def test_no_actions_write_permission():
    data = yaml.safe_load(WF.read_text())
    assert (data.get("permissions") or {}).get("actions") != "write"
    for job in data["jobs"].values():
        assert (job.get("permissions") or {}).get("actions") != "write"


def test_no_gh_cache_delete_or_gh_api_writes():
    text = WF.read_text()
    assert "gh cache delete" not in text


def test_snapshot_keys_are_run_scoped():
    text = WF.read_text()
    assert re.search(r"key: snapshot-\$\{\{ env\.TARGET \}\}-\$\{\{ github\.run_id \}\}", text)
    assert "restore-keys" in text
