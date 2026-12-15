"""Planted cases for the harness's own instruments.

Each test here feeds an instrument the input it must refuse, so that switching the
instrument off turns this file red. A check that has never refused anything is not
known to be on: on 2026-12-15 four instruments across this project were written,
tested against nothing, and read as working.

Every case is written as "the instrument says the honest thing about a subject it
cannot see", because that is the failure mode these gates actually had:

  * the quality gate returned PASS over an empty results tree - a universal over an
    empty set, printed as a clean verdict;
  * the funnel gate counted an absent file as 0 and printed "none found", so a stage
    that never wrote its output read as a target with no live hosts;
  * the phase gate's health check returned no error when the health report was
    missing, so it was off in exactly the case it exists to catch.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_funnel_gate as fg  # noqa: E402
import build_quality_gate as qg  # noqa: E402

GATE = ROOT / "scripts" / "phase_gate.py"
ALLOWLIST = ROOT / ".github" / "phase_gate_allowlist.txt"

CRITICAL_PHASES = (
    "dns_resolve",
    "gate_live",
    "gate_urls",
    "github_recon",
    "smart_fuzzing",
    "information_disclosure",
    "ssrf",
    "open_redirect",
    "access_control",
    "port_scan",
    "live_probe",
    "url_collection",
    "arjun",
)


def _clean_run(rd: Path, health: str | None = "# health\n\n## Overall: OK\n") -> Path:
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    (rd / "logs").mkdir(parents=True, exist_ok=True)
    for name in CRITICAL_PHASES:
        (rd / "meta" / "phases" / f"{name}.json").write_text(
            json.dumps({"phase": name, "status": "ok", "detail": "fixture"}), encoding="utf-8"
        )
    (rd / "logs" / "phase_failures.txt").write_text("", encoding="utf-8")
    if health is not None:
        (rd / "meta" / "pipeline_health.md").write_text(health, encoding="utf-8")
    return rd


def _run_gate(rd: Path, steps: dict, tmp_path: Path) -> subprocess.CompletedProcess:
    sp = tmp_path / "steps.json"
    sp.write_text(json.dumps(steps), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(GATE), "--results-dir", str(rd), "--steps", str(sp),
         "--allowlist", str(ALLOWLIST), "--stage-io-contract", ""],
        capture_output=True, text=True,
    )


# ---------------------------------------------------------------- quality gate

def test_quality_gate_refuses_to_pass_over_an_empty_tree(tmp_path: Path) -> None:
    """Nothing measured must not be PASS. It is the gate with no subject."""
    rd = tmp_path / "empty"
    rd.mkdir()
    report = qg.build(rd)
    assert report["verdict"] != "PASS", report
    assert report["verdict"] == "UNMEASURED"
    assert report["has_subject"] is False
    assert "not a pass" in report["operator"].lower()


def test_quality_gate_refuses_to_pass_when_gate0_never_ran(tmp_path: Path) -> None:
    """Phases and engine health exist, but no funnel gate: funnel integrity was not judged."""
    rd = tmp_path / "no-gate0"
    (rd / "meta" / "phases").mkdir(parents=True)
    (rd / "meta" / "phases" / "live_probe.json").write_text(
        json.dumps({"phase": "live_probe", "status": "ok"})
    )
    (rd / "meta" / "engine_health.json").write_text(json.dumps({"overall": "OK"}))
    report = qg.build(rd)
    assert report["verdict"] != "PASS", report
    assert any(f["code"] == "funnel_gate_absent" for f in report["findings"]), report["findings"]
    assert report["has_subject"] is True


def test_quality_gate_still_passes_a_measured_clean_run(tmp_path: Path) -> None:
    """The refusal must not be a blanket red: a measured clean run still reads PASS."""
    rd = tmp_path / "clean"
    (rd / "meta" / "phases").mkdir(parents=True)
    (rd / "meta" / "phases" / "live_probe.json").write_text(
        json.dumps({"phase": "live_probe", "status": "ok"})
    )
    (rd / "meta" / "engine_health.json").write_text(json.dumps({"overall": "OK"}))
    (rd / "meta" / "funnel_gate.json").write_text(json.dumps({"verdict": "FUNNEL_OK"}))
    report = qg.build(rd)
    assert report["verdict"] == "PASS", report


# ----------------------------------------------------------------- funnel gate

def test_funnel_gate_says_not_measured_for_an_absent_input(tmp_path: Path) -> None:
    """live/live.txt never written is not 'no live hosts'."""
    rd = tmp_path / "no-live"
    (rd / "urls").mkdir(parents=True)
    (rd / "urls" / "all.txt").write_text("http://a.example/1\n")
    (rd / "subdomains").mkdir()
    (rd / "subdomains" / "all_subs.txt").write_text("a.example\n")
    (rd / "subdomains" / "resolved.txt").write_text("a.example\n")
    report = fg.build(rd)
    assert "live/live.txt" in report["inputs_absent"], report["inputs_absent"]
    md = fg.render_md(report)
    row = [ln for ln in md.splitlines() if ln.startswith("| live.txt |")][0]
    assert "not measured" in row, row
    assert "no live hosts" not in row, row
    assert report["verdict"] != "FUNNEL_OK", report


def test_funnel_gate_distinguishes_absent_from_empty(tmp_path: Path) -> None:
    """An absent file and an empty file must not print the same word."""
    absent = tmp_path / "absent"
    (absent / "live").mkdir(parents=True)
    empty = tmp_path / "empty"
    (empty / "live").mkdir(parents=True)
    (empty / "live" / "live.txt").write_text("")
    a = fg.render_md(fg.build(absent))
    e = fg.render_md(fg.build(empty))
    a_row = [ln for ln in a.splitlines() if ln.startswith("| live.txt |")][0]
    e_row = [ln for ln in e.splitlines() if ln.startswith("| live.txt |")][0]
    assert a_row != e_row, (a_row, e_row)
    assert "not measured" in a_row
    assert "no live hosts" in e_row


def test_funnel_gate_refuses_a_missing_critical_phase(tmp_path: Path) -> None:
    """Both critical phase files absent, everything else healthy: not FUNNEL_OK."""
    rd = tmp_path / "no-phases"
    for rel, body in (
        ("subdomains/all_subs.txt", "a.example\n"),
        ("subdomains/resolved.txt", "a.example\n"),
        ("live/live.txt", "https://a.example\n"),
        ("urls/all.txt", "https://a.example/1\n"),
        ("urls/wayback.txt", ""),
        ("urls/gau.txt", ""),
        ("js/files.txt", ""),
    ):
        (rd / rel).parent.mkdir(parents=True, exist_ok=True)
        (rd / rel).write_text(body)
    report = fg.build(rd)
    assert set(report["phases_absent"]) >= {"live_probe", "url_collection"}
    assert report["verdict"] != "FUNNEL_OK", report


# ------------------------------------------------------------------ phase gate

def test_phase_gate_fails_when_the_health_report_never_appeared(tmp_path: Path) -> None:
    """A run whose health report is missing cannot claim its health is clean."""
    rd = _clean_run(tmp_path / "rd", health=None)
    proc = _run_gate(rd, {"s_a": {"outcome": "success"}}, tmp_path)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "pipeline_health.md" in proc.stdout


def test_phase_gate_passes_a_fully_measured_clean_run(tmp_path: Path) -> None:
    """The refusal is specific: with the report present, the same tree is clean."""
    rd = _clean_run(tmp_path / "rd")
    proc = _run_gate(rd, {"s_a": {"outcome": "success"}}, tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_phase_gate_still_names_a_killed_step(tmp_path: Path) -> None:
    """The planted case for check 1 must survive the change to check 4."""
    rd = _clean_run(tmp_path / "rd")
    proc = _run_gate(rd, {"s_killed": {"outcome": "failure"}}, tmp_path)
    assert proc.returncode == 1
    assert "step s_killed outcome=failure" in proc.stdout
