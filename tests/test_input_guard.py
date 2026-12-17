"""No stage may consume an absent or empty input and report a result.

Run 49539146847: `urls/all.txt` held 661 URLs when URL collection counted it and 0 bytes
when the JS stages read it. JS files, LinkFinder, SecretFinder, Cariddi, TruffleHog and
Mantra each ran zero iterations and printed a clean 0. Six zeros that read as "this target
has no JavaScript, no secrets and no endpoints", when the truth is that nothing was read.

These tests pin the guard's four states - not_run on a missing input, not_run on an empty
one, empty over a non-empty input, findings over a non-empty input - and pin the rule that
every converted stage in the workflow goes through it, because the next stage added with
`[ -s "$RD/..." ]` and `wc -l` would otherwise recreate exactly that page.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "scripts" / "pipeline_lib.sh"
WF = REPO / ".github" / "workflows" / "zero-track-hunter.yml"
REPORT = REPO / "scripts" / "pipeline_health_report.sh"

sys.path.insert(0, str(REPO / "scripts"))

import input_guard as ig  # noqa: E402


def make_run(tmp_path: Path, urls: int | None = 0, collection_count: int = 661) -> Path:
    """A results dir shaped like the last run: the collected file emptied after counting."""
    rd = tmp_path / "results" / "run"
    (rd / "urls").mkdir(parents=True)
    (rd / "meta" / "phases").mkdir(parents=True)
    if urls is not None:
        (rd / "urls" / "all.txt").write_text("".join(f"https://a.example/{i}\n" for i in range(urls)))
    (rd / "meta" / "phases" / "url_collection.json").write_text(
        json.dumps({"phase": "url_collection", "status": "ok", "detail": f"urls={collection_count}"})
    )
    return rd


# --------------------------------------------------------------------------- states


def test_empty_input_names_the_path_and_what_the_producer_counted(tmp_path):
    rd = make_run(tmp_path, urls=0)
    row = ig.check(rd, "js_analysis", ["urls/all.txt"])
    assert row["status"] == "empty"
    assert row["message"] == "not_run: input urls/all.txt is empty (the producer counted 661 at collection, 0 now) - the producer ran, so the zero is a fact about the target"
    assert row["producer"] == {"count": 661, "source": "phase url_collection detail urls=661"}


def test_a_recorded_producer_count_is_used_when_a_phase_record_is_absent(tmp_path):
    rd = make_run(tmp_path, urls=0)
    (rd / "meta" / "phases" / "url_collection.json").unlink()
    (rd / "js" / "bodies").mkdir(parents=True)
    for i in range(40):
        (rd / "js" / "bodies" / f"{i}.js").write_text("x")
    ig.cmd_record(argparse_ns(results_dir=str(rd), stage="javascript_analysis", path="js/bodies"))
    for p in (rd / "js" / "bodies").iterdir():
        p.unlink()
    row = ig.check(rd, "js_deep/linkfinder", ["js/bodies"])
    assert row["status"] == "empty"
    assert row["message"] == "not_run: input js/bodies is empty (the producer counted 40 at collection, 0 now) - the producer ran, so the zero is a fact about the target"


def argparse_ns(**kw):
    import argparse
    return argparse.Namespace(**kw)


def test_missing_input_is_not_reported_as_an_empty_one(tmp_path):
    rd = make_run(tmp_path, urls=None)
    row = ig.check(rd, "js_analysis", ["urls/all.txt"])
    assert row["status"] == "missing"
    assert row["message"].startswith("not_run: input urls/all.txt is missing")


def test_non_empty_input_lets_the_stage_run(tmp_path):
    rd = make_run(tmp_path, urls=3)
    row = ig.check(rd, "js_analysis", ["urls/all.txt"])
    assert row["status"] == "ok"
    assert row["message"] == ""


def test_a_directory_input_counts_the_files_a_scanner_would_read(tmp_path):
    rd = make_run(tmp_path, urls=3)
    bodies = rd / "js" / "bodies"
    bodies.mkdir(parents=True)
    for i in range(40):
        (bodies / f"{i}.js").write_text("x")
    row = ig.check(rd, "js_deep/linkfinder", ["js/bodies"])
    assert row["status"] == "ok"
    assert row["inputs"][0]["count"] == 40


def test_the_guard_returns_the_not_run_exit_code_through_the_shell_wrapper(tmp_path):
    rd = make_run(tmp_path, urls=0)
    out = subprocess.run(
        ["bash", "-c",
         f'. "{LIB}"; input_guard "{rd}" js_analysis "{rd}/urls/all.txt" --output "{rd}/js/files.txt" --unit URLs; echo "rc=$?"'],
        capture_output=True, text=True,
    )
    assert "rc=3" in out.stdout, out.stdout + out.stderr
    assert "not_run: input urls/all.txt is empty (the producer counted 661 at collection, 0 now) - the producer ran, so the zero is a fact about the target" in out.stdout


def test_the_shell_wrapper_forwards_flags_after_the_inputs(tmp_path):
    rd = make_run(tmp_path, urls=7)
    out = subprocess.run(
        ["bash", "-c",
         f'. "{LIB}"; input_guard "{rd}" js_analysis "{rd}/urls/all.txt" --output "{rd}/js/files.txt" --unit URLs; echo "rc=$?"'],
        capture_output=True, text=True,
    )
    assert "rc=0" in out.stdout, out.stdout + out.stderr
    ledger = [json.loads(l) for l in (rd / "meta" / "stage_inputs.jsonl").read_text().splitlines()]
    assert ledger[-1]["output"] == "js/files.txt"
    assert ledger[-1]["unit"] == "URLs"


# -------------------------------------------------------------- empty vs not_run


def test_zero_over_a_non_empty_input_is_kept_and_still_distinguishable(tmp_path):
    rd = make_run(tmp_path, urls=40)
    (rd / "js").mkdir(exist_ok=True)
    (rd / "js" / "bodies").mkdir()
    for i in range(40):
        (rd / "js" / "bodies" / f"{i}.js").write_text("x")
    (rd / "js_deep").mkdir()
    (rd / "js_deep" / "linkfinder_endpoints.txt").write_text("")
    ig.check(rd, "js_deep/linkfinder", ["js/bodies"])
    out = subprocess.run(
        ["python3", str(REPO / "scripts" / "input_guard.py"), "result",
         "--results-dir", str(rd), "--stage", "js_deep/linkfinder"],
        capture_output=True, text=True,
    )
    assert out.stdout.strip() == (
        "✅ js_deep/linkfinder: 0 findings over 40 JS bodies "
        "(empty - a real result over a non-empty input)"
    ), out.stdout


def test_findings_are_reported_over_their_input_not_alone(tmp_path):
    rd = make_run(tmp_path, urls=40)
    (rd / "js").mkdir(exist_ok=True)
    (rd / "js" / "bodies").mkdir()
    for i in range(40):
        (rd / "js" / "bodies" / f"{i}.js").write_text("x")
    (rd / "js_deep").mkdir()
    (rd / "js_deep" / "secretfinder_secrets.txt").write_text("a\nb\nc\n")
    ig.check(rd, "js_deep/secretfinder", ["js/bodies"])
    out = subprocess.run(
        ["python3", str(REPO / "scripts" / "input_guard.py"), "result",
         "--results-dir", str(rd), "--stage", "js_deep/secretfinder"],
        capture_output=True, text=True,
    )
    assert out.stdout.strip() == "✅ js_deep/secretfinder: 3 findings over 40 JS bodies"


def test_a_json_report_is_counted_by_entries_not_by_lines(tmp_path):
    rd = make_run(tmp_path, urls=1)
    (rd / "js_deep").mkdir()
    (rd / "js_deep" / "gitleaks_findings.json").write_text("[]\n")
    assert ig.count_output(rd / "js_deep" / "gitleaks_findings.json") == 0
    (rd / "js_deep" / "gitleaks_findings.json").write_text(json.dumps([{"rule": "x"}, {"rule": "y"}]))
    assert ig.count_output(rd / "js_deep" / "gitleaks_findings.json") == 2


# ------------------------------------------------------------------- anchor check


def test_anchor_reports_not_run_for_a_stage_that_read_an_emptied_file(tmp_path):
    rd = make_run(tmp_path, urls=0)
    ig.check(rd, "js_analysis", ["urls/all.txt"])
    result = ig.anchor(rd)
    stage = result["stages"]["js_analysis"]
    assert stage["status"] == "not_run"
    assert stage["message"] == "not_run: input urls/all.txt is empty (the producer counted 661 at collection, 0 now) - the producer ran, so the zero is a fact about the target"
    assert result["summary"]["not_run"] == 1


def test_anchor_separates_empty_from_findings(tmp_path):
    rd = make_run(tmp_path, urls=40)
    (rd / "js").mkdir(exist_ok=True)
    (rd / "js" / "bodies").mkdir()
    (rd / "js" / "bodies" / "a.js").write_text("x")
    (rd / "js_deep").mkdir()
    (rd / "js_deep" / "linkfinder_endpoints.txt").write_text("")
    ig.check(rd, "js_deep/linkfinder", ["js/bodies"])
    result = ig.anchor(rd)
    assert result["stages"]["js_deep/linkfinder"]["status"] == "empty"
    assert result["summary"]["empty"] == 1
    assert result["summary"]["findings"] == 0


def test_anchor_flags_a_stage_whose_input_was_emptied_after_it_ran(tmp_path):
    rd = make_run(tmp_path, urls=5)
    (rd / "js_deep").mkdir()
    (rd / "js_deep" / "mantra_findings.txt").write_text("k\n")
    (rd / "js").mkdir(exist_ok=True)
    (rd / "js" / "files.txt").write_text("https://a.example/a.js\n")
    ig.check(rd, "js_deep/mantra", ["js/files.txt"])
    (rd / "js" / "files.txt").write_text("")
    result = ig.anchor(rd)
    assert result["stages"]["js_deep/mantra"]["status"] == "input_lost_after_run"
    assert "cannot be re-derived" in result["stages"]["js_deep/mantra"]["message"]


def test_anchor_flags_a_stage_that_never_called_the_guard(tmp_path):
    rd = make_run(tmp_path, urls=5)
    result = ig.anchor(rd)
    assert result["stages"]["js_deep/linkfinder"]["status"] == "unanchored"
    assert result["summary"]["unanchored"] == len(ig.STAGE_REGISTRY)


def test_anchor_writes_its_artifact(tmp_path):
    rd = make_run(tmp_path, urls=0)
    ig.check(rd, "js_analysis", ["urls/all.txt"])
    out = subprocess.run(
        ["python3", str(REPO / "scripts" / "input_guard.py"), "anchor", "--results-dir", str(rd)],
        capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stderr
    artifact = json.loads((rd / "meta" / "anchor_check.json").read_text())
    assert artifact["schema"] == "bugbountyci.anchor_check.v1"
    assert "Anchor check" in out.stdout


# ------------------------------------------------- the rule, enforced on the repo


LATE = REPO / "scripts" / "run_late_fed_scanners.sh"


def test_every_converted_stage_asks_the_guard_and_prints_an_anchored_result():
    wf = WF.read_text()
    late = LATE.read_text()
    for entry in ig.STAGE_REGISTRY:
        stage = entry["stage"]
        # The late fed scanners live in their own script, called by the step.
        where, text = (late, late) if entry["phase"] == "late_scanners" else (wf, wf)
        assert f'input_guard "$RD" {stage}' in text, f"{stage} does not call the shared guard"
        assert f'stage_result "$RD" {stage}' in text, f"{stage} prints no anchored result"


def test_no_converted_stage_prints_a_bare_zero_again():
    wf = WF.read_text()
    for gone in (
        'echo "✅ LinkFinder endpoints: $(wc -l',
        'echo "✅ SecretFinder secrets: $(wc -l',
        'echo "✅ Cariddi findings: $(wc -l',
        'echo "✅ TruffleHog findings: $(wc -l',
        'echo "✅ Mantra findings: $(wc -l',
        'echo "✅ IDOR candidates: $(wc -l',
        'echo "✅ Subzy hits: $(wc -l',
    ):
        assert gone not in wf, f"a bare zero came back: {gone}"


def test_every_anchor_label_is_a_row_the_report_actually_prints():
    report = REPORT.read_text()
    for entry in ig.STAGE_REGISTRY:
        assert entry["label"] in report, (
            f'the anchor joins on "{entry["label"]}" but the report has no such row'
        )


def test_an_unanchored_row_names_the_input_it_did_not_read(tmp_path):
    """The cell said "no declared input" while the registry declares one.

    That sentence sent the operator looking for a missing declaration instead of a
    stage that never recorded what it read. The row has to name the input.
    """
    import os
    import shutil
    import uuid

    name = f"pytest-{uuid.uuid4().hex[:8]}"
    rd = REPO / "results" / name
    try:
        (rd / "urls").mkdir(parents=True)
        (rd / "meta" / "phases").mkdir(parents=True)
        (rd / "urls" / "all.txt").write_text("https://a.example/1\n")
        out = subprocess.run(
            ["bash", str(REPORT)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            env={**os.environ, "TIMESTAMP": name},
        )
        text = out.stdout + out.stderr
        assert "no record of reading urls/all.txt" in text, text[-2000:]
        assert "no declared input to anchor it to" not in text, text[-2000:]
    finally:
        shutil.rmtree(rd, ignore_errors=True)
