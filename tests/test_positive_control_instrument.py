"""The positive control must be able to fail.

`assert_positive_control.py` is the instrument that proves the harness still finds a bug
it is supposed to find. It had no test at all: nothing fed it a wrong answer and required
it to refuse, so a change that made it always exit 0 would have been invisible.

Three cases, one per way it can be wrong:
  * the control found the wrong fields        -> exit 1
  * the control could not test at all         -> exit 1 (never a pass)
  * the control held                          -> exit 0
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "assert_positive_control.py"


def _run(payload: dict, tmp_path: Path) -> subprocess.CompletedProcess:
    p = tmp_path / "mass_assignment.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return subprocess.run([sys.executable, str(SCRIPT), str(p)], capture_output=True, text=True)


def test_the_control_refuses_when_the_wrong_fields_are_stored(tmp_path: Path) -> None:
    proc = _run({"tested": 4, "findings": [{"field": "role", "stored": True},
                                           {"field": "nickname", "stored": True}]}, tmp_path)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "no longer reports two stored fields" in proc.stderr


def test_the_control_refuses_when_it_could_not_test(tmp_path: Path) -> None:
    """An unmeasured control is a failure, not a pass: that is the whole point."""
    proc = _run({"unmeasured": "no lab credentials"}, tmp_path)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "could not test" in proc.stderr


def test_the_control_passes_when_it_holds(tmp_path: Path) -> None:
    proc = _run({"tested": 2, "findings": [{"field": "role", "stored": True},
                                          {"field": "tenant_id", "stored": True}]}, tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "positive control holds" in proc.stdout
