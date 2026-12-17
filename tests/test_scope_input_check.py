"""A stage that fetches must read the file the scope step wrote, not the one it was collected into.

Run 50057082301, 2026-12-17: `url_collection` filtered its own surface and wrote `urls/all_in_scope.txt` -
27,902 URLs in, 27,652 out, 250 dropped, printed into logs/scope_use_check.log. The next stage that fetches
opened `urls/all.txt` (workflow line 2177), so the filtered file was written and read by nothing, and the
run's own record said `javascript_analysis files=400 input_urls=27902`. The filter ran, reported nothing a
reader could see, and had no effect on the traffic.

This is the check that would have caught it at that moment, and it is deliberately about files rather than
about intentions:

  * the file the stage opened must be the file the scope step wrote (same bytes, wherever it lives)
  * the count the stage declares must be that file's row count
  * a scope file with no rows is not a pass: it is `unmeasured`, because nothing was there to read

Exit 0 when both hold, 1 when the stage read the wrong file or declared the wrong count, 3 when the scope
step produced no rows at all. The sentence names both files and both counts in every case, so a refusal can
be read without the log.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "scope_input_check.py"


def rows(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())


def ledger(tmp_path: Path, read_file: Path | None, count: int, stage: str = "js_analysis") -> Path:
    """The row the input guard writes when a stage asks whether its input is there."""
    rd = tmp_path / "results"
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    p = rd / "meta" / "stage_inputs.jsonl"
    if read_file is None:
        p.write_text("")
        return p
    rel = os.path.relpath(read_file, rd)
    p.write_text(json.dumps({"schema": "x", "kind": "check", "stage": stage, "status": "ok",
                             "input": rel, "inputs": [{"count": count}], "unit": "URLs"}) + "\n")
    return p


def run(tmp_path: Path, ledger_path: Path, scope_file: Path, declared: int | None = None):
    rd = tmp_path / "results"
    argv = [sys.executable, str(SCRIPT), "--results-dir", str(rd), "--stage", "js_analysis",
            "--scope-file", str(scope_file), "--stage-inputs", str(ledger_path),
            "--json-out", str(tmp_path / "scope_input.json")]
    if declared is not None:
        argv += ["--declared-count", str(declared)]
    cp = subprocess.run(argv, capture_output=True, text=True)
    payload = json.loads((tmp_path / "scope_input.json").read_text()) if (tmp_path / "scope_input.json").is_file() else {}
    return cp, payload


def a_pair(tmp_path: Path, kept: int = 3, collected: int = 5) -> tuple[Path, Path]:
    rd = tmp_path / "results"
    (rd / "urls").mkdir(parents=True, exist_ok=True)
    scope = rd / "urls" / "all_in_scope.txt"
    scope.write_text("".join("https://www.a.example/%d\n" % i for i in range(kept)))
    collected_file = rd / "urls" / "all.txt"
    collected_file.write_text("".join("https://www.a.example/%d\n" % i for i in range(collected)))
    return collected_file, scope


def test_a_stage_that_reads_the_scope_files_own_rows_is_ok(tmp_path):
    _collected, scope = a_pair(tmp_path)
    cp, payload = run(tmp_path, ledger(tmp_path, scope, 3), scope)
    assert cp.returncode == 0, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["verdict"] == "ok", payload
    assert payload["read_rows"] == 3 and payload["scope_rows"] == 3, payload


def test_a_stage_that_read_the_collected_file_is_refused_and_both_files_are_named(tmp_path):
    collected, scope = a_pair(tmp_path)
    cp, payload = run(tmp_path, ledger(tmp_path, collected, 5), scope)
    assert cp.returncode == 1, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["verdict"] == "refused", payload
    assert "all.txt" in payload["sentence"] and "all_in_scope.txt" in payload["sentence"], payload["sentence"]
    assert payload["read_rows"] == 5 and payload["scope_rows"] == 3, payload


def test_a_declared_count_that_disagrees_with_the_scope_file_is_refused(tmp_path):
    _collected, scope = a_pair(tmp_path)
    cp, payload = run(tmp_path, ledger(tmp_path, scope, 27902), scope)
    assert cp.returncode == 1, (cp.returncode, cp.stdout, cp.stderr)
    assert "27902" in payload["sentence"] and "3" in payload["sentence"], payload["sentence"]


def test_a_scope_file_with_no_rows_is_unmeasured_not_ok(tmp_path):
    collected, scope = a_pair(tmp_path, kept=0)
    cp, payload = run(tmp_path, ledger(tmp_path, scope, 0), scope)
    assert cp.returncode == 3, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["verdict"] == "unmeasured", payload
    assert "no rows" in payload["sentence"], payload["sentence"]


def test_the_same_bytes_under_another_path_are_accepted(tmp_path):
    """A copy is the same file for this purpose; what matters is what was read, not where it sits."""
    _collected, scope = a_pair(tmp_path)
    copy = scope.parent / "copy_of_scope.txt"
    copy.write_text(scope.read_text())
    cp, payload = run(tmp_path, ledger(tmp_path, copy, 3), scope)
    assert cp.returncode == 0, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["same_bytes"] is True, payload


def test_a_stage_with_no_ledger_row_cannot_pass(tmp_path):
    """A stage that never recorded which file it opened has told this check nothing."""
    _collected, scope = a_pair(tmp_path)
    cp, payload = run(tmp_path, ledger(tmp_path, None, 0), scope)
    assert cp.returncode == 1, (cp.returncode, cp.stdout, cp.stderr)
    assert "wrote no check row" in payload["sentence"], payload["sentence"]


def test_all_stages_names_every_stage_that_read_an_unfiltered_surface(tmp_path):
    _collected, scope = a_pair(tmp_path)
    rd = tmp_path / "results"
    good = rd / "urls" / "all_in_scope.txt"
    bad = rd / "urls" / "all.txt"
    lines = [json.dumps({"kind": "check", "stage": "js_analysis", "status": "ok",
                         "input": os.path.relpath(good, rd), "unit": "URLs", "inputs": [{"count": 3}]}),
             json.dumps({"kind": "check", "stage": "live_probe", "status": "ok",
                         "input": os.path.relpath(bad, rd), "unit": "URLs", "inputs": [{"count": 5}]}),
             json.dumps({"kind": "check", "stage": "js_deep", "status": "ok",
                         "input": "js/bodies", "unit": "JS bodies", "inputs": [{"count": 9}]})]
    led = rd / "meta" / "stage_inputs.jsonl"
    led.parent.mkdir(parents=True, exist_ok=True)
    led.write_text("\n".join(lines) + "\n")
    cp = subprocess.run([sys.executable, str(SCRIPT), "--results-dir", str(rd), "--all-stages",
                         "--scope-file", str(scope), "--json-out", str(tmp_path / "all.json")],
                        capture_output=True, text=True)
    payload = json.loads((tmp_path / "all.json").read_text())
    assert cp.returncode == 1, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["compared"] == ["js_analysis"], payload
    assert any("live_probe" in o for o in payload["offenders"]), payload
    assert "live_probe" in payload["sentence"], payload["sentence"]
    assert "js_deep" not in payload["compared"] and not any("js_deep" in o for o in payload["offenders"])


def test_all_stages_says_when_it_compared_nothing(tmp_path):
    _collected, scope = a_pair(tmp_path)
    rd = tmp_path / "results"
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "stage_inputs.jsonl").write_text("")
    cp = subprocess.run([sys.executable, str(SCRIPT), "--results-dir", str(rd), "--all-stages",
                         "--scope-file", str(scope), "--json-out", str(tmp_path / "all.json")],
                        capture_output=True, text=True)
    payload = json.loads((tmp_path / "all.json").read_text())
    assert cp.returncode == 3, (cp.returncode, cp.stdout, cp.stderr)
    assert "compared nothing" in payload["sentence"], payload["sentence"]
