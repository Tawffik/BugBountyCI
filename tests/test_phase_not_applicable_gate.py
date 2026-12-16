"""A not_applicable phase passes the gate only when it names its precondition."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def _gate():
    spec = importlib.util.spec_from_file_location("phase_gate", ROOT / "scripts" / "phase_gate.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _tree(tmp_path: Path, status: str, precondition: str | None) -> Path:
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    doc = {"phase": "vulnerable_components", "status": status}
    if precondition is not None:
        doc["precondition"] = precondition
    (phases / "vulnerable_components.json").write_text(json.dumps(doc))
    return tmp_path


def test_named_precondition_passes_the_phase_gate(tmp_path: Path):
    errs = _gate().phase_integrity_errors(_tree(tmp_path, "not_applicable", "no host served a manifest"))
    assert errs == [], errs


def test_missing_precondition_fails_the_phase_gate(tmp_path: Path):
    errs = _gate().phase_integrity_errors(_tree(tmp_path, "not_applicable", None))
    assert len(errs) == 1 and "no precondition" in errs[0], errs


def test_not_configured_still_fails(tmp_path: Path):
    """The new status must not have quietly swallowed the old one."""
    errs = _gate().phase_integrity_errors(_tree(tmp_path, "not_configured", None))
    assert len(errs) == 1 and "not_configured" in errs[0], errs
