"""The run-state vocabulary: every zero says which kind of zero it is.

The defect these tests exist for is on run 49539146847: gau, otx, js_cdx, html_extract
and ASN/CIDR all printed 0, at least three of them for different reasons, and the
funnel could not tell a reader which was which.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import run_states  # noqa: E402
from passive_provider_probe import verdict_for_source  # noqa: E402


@pytest.fixture(autouse=True)
def tools_present(monkeypatch):
    """Every tool installed, unless a test removes it.

    The box this suite runs on has none of the Go tools, and a missing tool outranks
    every other reading by design, so without this every stage would be
    not_configured and the other states could not be tested at all.
    """
    monkeypatch.setattr(run_states.shutil, "which", lambda name: "/usr/bin/" + name)


def phase(rd: Path, name: str, status: str, detail: str = "") -> None:
    p = rd / "meta" / "phases"
    p.mkdir(parents=True, exist_ok=True)
    (p / f"{name}.json").write_text(
        json.dumps({"phase": name, "status": status, "detail": detail})
    )


def lines(rd: Path, rel: str, n: int) -> None:
    p = rd / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(f"x{i}\n" for i in range(n)))


def test_the_states_are_the_vocabulary():
    # cut_short joined on 2026-12-17 (run 50057082301): a scanner stopped at its wall-clock budget had
    # covered part of its input, which is neither `empty` (a measurement over the whole input) nor
    # `broken` (the tool did what it was given time to do). The sentence it carries has both numbers.
    assert run_states.STATES == ("not_configured", "broken", "empty", "cut_short", "absent", "ok")
    assert run_states.render("not_configured", ["PDCP_API_KEY"]) == "not_configured (PDCP_API_KEY)"
    assert run_states.render("broken") == "broken"


def test_a_missing_key_is_not_configured_even_when_the_phase_says_empty(tmp_path: Path):
    """The ASN defect: the writer said `empty`, the row printed a green 0."""
    lines(tmp_path, "subdomains/asn_ips.txt", 0)
    phase(tmp_path, "asn_discovery", "empty", "cidrs=0 asn_ips=0 source=none")
    rs = run_states.RunStates(str(tmp_path), env={})
    state, missing, reason = rs.resolve("ASN/CIDR-derived candidates", 0)
    assert state == "not_configured"
    assert "PDCP_API_KEY" in missing
    assert "cannot have measured" in reason


def test_an_aborted_tool_is_broken_even_with_an_empty_file(tmp_path: Path):
    lines(tmp_path, "subdomains/amass.txt", 0)
    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "logs" / "timeouts.tsv").write_text(
        "subdomain_enumeration\t90\t90\t124\tABORTED\tamass -d example.com\n"
    )
    rs = run_states.RunStates(str(tmp_path), env={})
    # the aborted row belongs to the phase, and the phase label is what maps
    stage = run_states.BY_LABEL["Amass raw candidates (passive)"]
    assert stage.phase is None  # this row has no phase of its own
    state, _missing, reason = rs.resolve("Raw candidate names (subfinder+assetfinder+crt.sh+brute)", 0)
    assert state == "broken"
    assert "ABORTED" in reason


def test_a_phase_error_is_broken(tmp_path: Path):
    lines(tmp_path, "subdomains/resolved.txt", 0)
    phase(tmp_path, "dns_resolve", "error", "0 resolved from raw>0")
    rs = run_states.RunStates(str(tmp_path), env={})
    state, _m, reason = rs.resolve("DNS-confirmed subdomains", 0)
    assert state == "broken"
    assert "0 resolved" in reason


def test_a_missing_tool_outranks_the_artefact(tmp_path: Path, monkeypatch):
    """A tool that is not on the box cannot have produced a zero about the target."""
    monkeypatch.setattr(run_states.shutil, "which", lambda name: None)
    lines(tmp_path, "targeted/cariddi_findings.txt", 0)
    rs = run_states.RunStates(str(tmp_path), env={})
    state, missing, _r = rs.resolve("Cariddi findings (endpoints/secrets/extensions)", 0)
    assert state == "not_configured"
    assert missing == ["cariddi"]


def test_an_empty_artefact_from_a_tool_with_no_requirements_is_empty(tmp_path: Path):
    """A stage that ran, wrote its output file, and found nothing is a measurement."""
    lines(tmp_path, "js_deep/secretfinder_secrets.txt", 0)
    rs = run_states.RunStates(str(tmp_path), env={})
    state, _m, reason = rs.resolve("SecretFinder secrets (from JS bodies)", 0)
    assert state == "empty"
    assert "no failure" in reason


def test_no_artefact_and_no_record_is_absent(tmp_path: Path):
    rs = run_states.RunStates(str(tmp_path), env={})
    state, _m, _r = rs.resolve("Permutation-discovered subdomains", None)
    assert state == "absent"


def test_ok_phase_with_nothing_left_is_broken(tmp_path: Path):
    """The emptied-file shape: the phase recorded 661 URLs and the file holds none."""
    lines(tmp_path, "urls/all.txt", 0)
    phase(tmp_path, "url_collection", "ok", "urls=661")
    rs = run_states.RunStates(str(tmp_path), env={})
    state, _m, reason = rs.resolve("Collected URLs", 0)
    assert state == "broken"
    assert "661" in reason


def test_a_positive_count_is_a_count(tmp_path: Path):
    lines(tmp_path, "targeted/arjun_params.txt", 33)
    rs = run_states.RunStates(str(tmp_path), env={})
    state, _m, _r = rs.resolve("Arjun hidden parameters", 33)
    assert state == "ok"
    assert rs.cell_for("Arjun hidden parameters", 33) == "ok (33)"


def test_a_source_row_takes_its_state_from_the_collector_record(tmp_path: Path):
    (tmp_path / "meta").mkdir(parents=True, exist_ok=True)
    (tmp_path / "meta" / "url_sources_health.json").write_text(json.dumps({
        "sources": {
            "gau": {"count": 0, "state": "broken", "reason": "wayback holds 1 record"},
            "otx": {"count": 0, "state": "not_configured", "missing": ["OTX_API_KEY"],
                    "reason": "403 authentication required"},
            "wayback_js": {"count": 0, "state": "empty", "reason": "no JS in the archive"},
        }
    }))
    rs = run_states.RunStates(str(tmp_path), env={})
    assert rs.resolve("Passive archive: gau", None)[0] == "broken"
    state, missing, _ = rs.resolve("Passive archive: otx", None)
    assert state == "not_configured" and missing == ["OTX_API_KEY"]
    assert rs.cell_for("Passive archive: otx") == "not_configured (OTX_API_KEY)"
    assert rs.resolve("Passive archive: wayback JS (CDX)", None)[0] == "empty"


def test_toolchain_row_names_the_tools_that_never_arrived(tmp_path: Path):
    (tmp_path / "meta").mkdir(parents=True, exist_ok=True)
    (tmp_path / "meta" / "toolchain.json").write_text(json.dumps({
        "checked": 24,
        "missing_at_start": ["gau", "cariddi", "corsy"],
        "missing_after_install": ["corsy"],
    }))
    rs = run_states.RunStates(str(tmp_path), env={})
    state, missing, _ = rs.resolve("Toolchain (tools this run depends on)", None)
    assert state == "not_configured"
    assert missing == ["corsy"]

    (tmp_path / "meta" / "toolchain.json").write_text(json.dumps({
        "checked": 24, "missing_at_start": ["gau"], "missing_after_install": [],
    }))
    rs = run_states.RunStates(str(tmp_path), env={})
    assert rs.cell_for("Toolchain (tools this run depends on)") == \
        "ok (1 of 24 installed during the run)"


def test_no_row_may_print_a_bare_zero(tmp_path: Path):
    """The rule, as a test: a cell that is a number is a defect in the row."""
    lines(tmp_path, "urls/all.txt", 0)
    lines(tmp_path, "live/live.txt", 3)
    phase(tmp_path, "url_collection", "ok", "urls=0")
    rs = run_states.RunStates(str(tmp_path), env={})
    for label, row in rs.classify_all().items():
        cell = str(row["cell"])
        assert not cell.strip().isdigit(), f"{label} printed the bare number {cell}"
        assert cell.split(" ")[0] in run_states.STATES, f"{label} printed {cell!r}"


def test_summary_counts_every_state(tmp_path: Path):
    lines(tmp_path, "targeted/arjun_params.txt", 33)
    lines(tmp_path, "urls/all.txt", 0)
    phase(tmp_path, "dns_resolve", "error", "0 resolved")
    rs = run_states.RunStates(str(tmp_path), env={})
    counts = rs.counts()
    assert set(counts) == set(run_states.STATES)
    assert sum(counts.values()) == len(run_states.STAGES)
    summary = rs.summary()
    assert "Run states: not_configured" in summary
    assert "broken" in summary and "empty" in summary


def test_cli_writes_the_artefact(tmp_path: Path):
    lines(tmp_path, "urls/all.txt", 0)
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_states.py"),
         "--results-dir", str(tmp_path)],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    assert r.returncode == 0, r.stderr
    assert "Run states:" in r.stdout
    data = json.loads((tmp_path / "meta" / "run_states.json").read_text())
    assert data["schema"] == "bugbountyci.run_states.v1"
    assert data["counts"]["broken"] + data["counts"]["empty"] > 0


# --- the provider probe's verdicts -------------------------------------------

def test_provider_evidence_decides_the_collector_state():
    holds = {"wayback": {"verdict": "data_exists", "records": 1},
             "commoncrawl": {"verdict": "no_records"},
             "otx": {"verdict": "needs_key", "missing": ["OTX_API_KEY"]},
             "urlscan": {"verdict": "data_exists", "records": 1}}
    v = verdict_for_source(0, holds, ["wayback", "commoncrawl", "otx", "urlscan"])
    assert v["state"] == "broken" and "wayback" in v["reason"]

    keyed = {"otx": {"verdict": "needs_key", "missing": ["OTX_API_KEY"]},
             "wayback": {"verdict": "no_records"}}
    v = verdict_for_source(0, keyed, ["wayback", "otx"])
    assert v["state"] == "not_configured" and v["missing"] == ["OTX_API_KEY"]

    nothing = {"wayback": {"verdict": "no_records"}, "commoncrawl": {"verdict": "no_records"}}
    assert verdict_for_source(0, nothing, ["wayback", "commoncrawl"])["state"] == "empty"

    dead = {"wayback": {"verdict": "unreachable"}}
    assert verdict_for_source(0, dead, ["wayback"])["state"] == "broken"

    assert verdict_for_source(5, dead, ["wayback"])["state"] == "ok"


# --- the converted writers -----------------------------------------------------

def _run(script, *args, env=None):
    import os
    e = dict(os.environ)
    for k in ("PDCP_API_KEY",):
        e.pop(k, None)
    e.update(env or {})
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args],
                          capture_output=True, text=True, cwd=str(ROOT), env=e)


def _path_with(tmp_path: Path, *tools: str) -> str:  # noqa: D103
    """A PATH on which these tools exist, so 'missing tool' does not mask the test."""
    import os
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for t in tools:
        f = bindir / t
        f.write_text("#!/bin/sh\nexit 0\n")
        f.chmod(0o755)
    return f"{bindir}:{os.environ.get('PATH', '')}"


def test_toolchain_state_records_names_at_start_and_after_install(tmp_path: Path):
    (tmp_path / ".tmp").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".tmp" / "tools_missing_at_start.txt").write_text("gau\ncariddi\n")
    r = _run("write_toolchain_state.py", "--results-dir", str(tmp_path), "--when", "start")
    assert r.returncode == 0, r.stderr
    data = json.loads((tmp_path / "meta" / "toolchain.json").read_text())
    assert data["missing_at_start"] == ["gau", "cariddi"]
    assert data["missing_after_install"] == []

    (tmp_path / ".tmp" / "tools_verified.txt").write_text(
        "\u2705 gau\n\u26a0\ufe0f cariddi missing\n")
    r = _run("write_toolchain_state.py", "--results-dir", str(tmp_path), "--when", "after")
    data = json.loads((tmp_path / "meta" / "toolchain.json").read_text())
    assert data["missing_after_install"] == ["cariddi"]
    assert data["missing_at_start"] == ["gau", "cariddi"]


def test_a_stage_with_no_artefact_is_judged_on_its_requirements(tmp_path: Path):
    """An AI provider key or an auth cookie has no file to count."""
    rs = run_states.RunStates(str(tmp_path), env={"AUTH_COOKIE": "c"})
    assert rs.resolve("Authenticated surface (AUTH_COOKIE/AUTH_HEADER)", None)[0] == "ok"
    rs = run_states.RunStates(str(tmp_path), env={})
    state, missing, _ = rs.resolve("Authenticated surface (AUTH_COOKIE/AUTH_HEADER)", None)
    assert state == "not_configured"
    assert missing == ["AUTH_COOKIE", "AUTH_HEADER"]


def test_an_ok_phase_without_an_artefact_is_not_broken(tmp_path: Path):
    phase(tmp_path, "ai_report", "ok", "report written via Groq")
    rs = run_states.RunStates(str(tmp_path), env={"GROQ_API_KEY": "k"})
    assert rs.resolve("AI report findings section", None)[0] == "ok"
