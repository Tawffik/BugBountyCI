"""pipeline_health.md producer must surface critical phase errors."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _mod():
    path = ROOT / "scripts" / "collect_phase_integrity_flags.py"
    spec = importlib.util.spec_from_file_location("collect_phase_integrity_flags", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_smart_fuzzing_error_produces_flag(tmp_path: Path):
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    (phases / "smart_fuzzing.json").write_text(
        json.dumps({"phase": "smart_fuzzing", "status": "error", "detail": "FFUF_PARSE_FAILURE"})
    )
    flags = _mod().collect_phase_integrity_flags(str(tmp_path))
    assert any("smart_fuzzing" in f and "error" in f.lower() for f in flags)


def test_empty_phase_does_not_flag(tmp_path: Path):
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    (phases / "ssrf.json").write_text(
        json.dumps({"phase": "ssrf", "status": "empty", "detail": "0 candidates"})
    )
    flags = _mod().collect_phase_integrity_flags(str(tmp_path))
    assert flags == []


def test_malformed_phase_file_flagged(tmp_path: Path):
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    (phases / "access_control.json").write_text("{not-json")
    flags = _mod().collect_phase_integrity_flags(str(tmp_path))
    assert any("malformed" in f.lower() for f in flags)


def test_full_run_still_flags_the_absent_phase(tmp_path: Path):
    """The narrowing must not lose the aiven shape: 12 of 13 present, one absent."""
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    for name in _mod().CRITICAL_PHASES:
        if name == "information_disclosure":
            continue
        (phases / f"{name}.json").write_text(
            json.dumps({"phase": name, "status": "ok", "detail": ""})
        )
    flags = _mod().collect_phase_integrity_flags(str(tmp_path))
    assert any("information_disclosure" in f and "absent" in f for f in flags), flags
    assert len(flags) == 1, flags


def test_partial_tree_does_not_flag_absence(tmp_path: Path):
    """A tree with two phases is a partial run, not thirteen silent failures."""
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    for name in ("dns_resolve", "ssrf"):
        (phases / f"{name}.json").write_text(
            json.dumps({"phase": name, "status": "empty", "detail": "0 candidates"})
        )
    assert _mod().collect_phase_integrity_flags(str(tmp_path)) == []


def test_not_applicable_with_a_precondition_is_informational(tmp_path: Path):
    """The fourth status: out of scope, named, and neither a pass nor a failure."""
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    (phases / "vulnerable_components.json").write_text(
        json.dumps({"phase": "vulnerable_components", "status": "not_applicable",
                    "precondition": "no host served a manifest"})
    )
    flags = _mod().collect_phase_integrity_flags(str(tmp_path))
    assert len(flags) == 1
    assert "not_applicable" in flags[0]
    assert "no host served a manifest" in flags[0]
    # it must not read as a defect: the phase gate refuses on markers, not on this word
    assert "phase=not_applicable with no precondition" not in flags[0]


def test_not_applicable_without_a_precondition_is_refused(tmp_path: Path):
    """The word may not be used as a quiet pass: no precondition, no exemption."""
    phases = tmp_path / "meta" / "phases"
    phases.mkdir(parents=True)
    (phases / "asn_discovery.json").write_text(
        json.dumps({"phase": "asn_discovery", "status": "not_applicable"})
    )
    flags = _mod().collect_phase_integrity_flags(str(tmp_path))
    assert any("not_applicable with no precondition" in f for f in flags), flags
