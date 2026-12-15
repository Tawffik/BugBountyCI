#!/usr/bin/env python3
"""Offline tests for scripts/stage_io.py — the declared-IO contract and its gate.

The gate exists because of one real defect: on run 49539146847 `urls/all.txt` was
declared, held 661 URLs when the collection stage finished (its phase record says
`urls=661`), and was 0 bytes when the report read it. These tests pin the two
behaviours that catch it and the two that keep the gate from crying wolf.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import stage_io  # noqa: E402

WORKFLOW = """\
name: test
on: workflow_dispatch
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: "Collect"
        id: s_collect
        continue-on-error: true
        run: |
          RD="results/1-1"
          . scripts/pipeline_lib.sh 2>/dev/null || true
          phase_begin "$RD" "url_collection"
          echo "http://a/" > "$RD/urls/all.txt"
          echo "http://b/" > "$RD/urls/katana.txt"
          phase_statement "$RD" "url_collection" "urls=661"
          write_phase_status "$RD" "url_collection" "ok" "urls=661"
      - name: "Report"
        id: s_report
        continue-on-error: true
        run: |
          RD="results/1-1"
          wc -l "$RD/urls/all.txt"
      - name: "Skipped stage"
        id: s_off
        if: false
        run: |
          RD="results/1-1"
          write_phase_status "$RD" "off_stage" "skipped" "ENABLE is not true"
          : > "$RD/urls/off.txt"
"""


def _write_workflow(tmp_path: Path) -> Path:
    wf = tmp_path / ".github" / "workflows" / "zero-track-hunter.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(WORKFLOW, encoding="utf-8")
    # the extractor resolves helper-script IO against the repo root
    (tmp_path / "scripts").mkdir()
    return wf


def _artifact(tmp_path: Path, files: dict[str, bytes], phases: dict[str, dict] | None = None) -> Path:
    rd = tmp_path / "results" / "1-1"
    for rel, body in files.items():
        p = rd / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
    for name, rec in (phases or {}).items():
        p = rd / "meta" / "phases" / f"{name}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rec), encoding="utf-8")
    return rd


def test_positive_stated_count_makes_an_output_nonempty(tmp_path):
    wf = _write_workflow(tmp_path)
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b"", "urls/katana.txt": b"http://b/\n"},
        {"url_collection": {"phase": "url_collection", "status": "ok", "detail": "urls=661"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    collect = next(s for s in contract["stages"] if s["id"] == "s_collect")
    all_txt = next(o for o in collect["outputs"] if o["path"] == "urls/all.txt")
    assert all_txt["expect"] == "nonempty"
    assert "661" in all_txt["evidence"]
    katana = next(o for o in collect["outputs"] if o["path"] == "urls/katana.txt")
    # the aggregate count belongs to all.txt, not to every file in the directory
    assert katana["expect"] == "present"


def test_emptied_aggregate_fails_the_gate(tmp_path):
    wf = _write_workflow(tmp_path)
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b"", "urls/katana.txt": b"http://b/\n"},
        {"url_collection": {"phase": "url_collection", "status": "ok", "detail": "urls=661"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    failures, warnings, summary = stage_io.check_stage_io(rd, contract)
    assert summary["failures"] == 1
    assert "urls/all.txt" in failures[0]
    assert "0 bytes" in failures[0]
    assert "661" in failures[0]


def test_absent_unconfirmed_output_warns_and_does_not_fail(tmp_path):
    wf = _write_workflow(tmp_path)
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b"http://a/\n"},
        {"url_collection": {"phase": "url_collection", "status": "ok", "detail": "urls=1"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    collect = next(s for s in contract["stages"] if s["id"] == "s_collect")
    katana = next(o for o in collect["outputs"] if o["path"] == "urls/katana.txt")
    assert katana["verified"] is False and katana["enforce"] == "warn"
    failures, warnings, _ = stage_io.check_stage_io(rd, contract)
    assert failures == []
    assert any("urls/katana.txt" in w for w in warnings)


def test_verified_output_absent_at_end_fails(tmp_path):
    wf = _write_workflow(tmp_path)
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b"http://a/\n", "urls/katana.txt": b"http://b/\n"},
        {"url_collection": {"phase": "url_collection", "status": "ok", "detail": "urls=1"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    # the file was there when the contract was built and is gone at the end of a run
    (rd / "urls" / "katana.txt").unlink()
    failures, _warnings, _ = stage_io.check_stage_io(rd, contract)
    assert any("urls/katana.txt" in f and "absent" in f for f in failures)


def test_a_stage_that_says_it_was_skipped_is_not_failed(tmp_path):
    wf = _write_workflow(tmp_path)
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b"http://a/\n"},
        {
            "url_collection": {"phase": "url_collection", "status": "ok", "detail": "urls=1"},
            "off_stage": {"phase": "off_stage", "status": "skipped", "detail": "ENABLE is not true"},
        },
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    failures, warnings, _ = stage_io.check_stage_io(rd, contract)
    assert not any("off.txt" in f for f in failures)
    assert not any("off.txt" in w for w in warnings)


def test_reader_before_writer_is_reported(tmp_path):
    wf = tmp_path / ".github" / "workflows" / "zero-track-hunter.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text(
        """\
name: t
on: workflow_dispatch
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: "Reader"
        id: s_reader
        run: |
          RD="results/1-1"
          cat "$RD/urls/later.txt"
      - name: "Writer"
        id: s_writer
        run: |
          RD="results/1-1"
          echo x > "$RD/urls/later.txt"
""",
        encoding="utf-8",
    )
    (tmp_path / "scripts").mkdir()
    contract = stage_io.build_contract(wf, artifact=None, run_id="1")
    reader = next(s for s in contract["stages"] if s["id"] == "s_reader")
    inp = next(i for i in reader["inputs"] if i["path"] == "urls/later.txt")
    assert inp["kind"] == "order_violation"
    assert inp["producer"] == "s_writer"


def test_committed_contract_matches_the_workflow():
    """A contract generated from an older workflow gates the wrong thing silently."""
    contract_path = ROOT / "docs" / "STAGE_IO_CONTRACT.json"
    if not contract_path.exists():
        pytest.skip("no committed contract")
    committed = json.loads(contract_path.read_text(encoding="utf-8"))
    fresh = stage_io.build_contract(ROOT / ".github" / "workflows" / "zero-track-hunter.yml")
    assert [s["id"] for s in committed["stages"]] == [s["id"] for s in fresh["stages"]], (
        "docs/STAGE_IO_CONTRACT.json is stale: regenerate it with "
        "python3 scripts/stage_io.py emit --artifact <a results tree>"
    )


def test_documents_are_generated_from_the_contract(tmp_path):
    wf = _write_workflow(tmp_path)
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b"", "urls/katana.txt": b"http://b/\n"},
        {"url_collection": {"phase": "url_collection", "status": "ok", "detail": "urls=661"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    table = stage_io.render_stage_table(contract)
    flow = stage_io.render_dataflow(contract)
    assert "| # | Stage | Declares |" in table
    assert "urls/all.txt" in table or "urls/all.txt" in flow
    assert "Dead outputs:" in flow


def test_unconfirmed_declarations_are_a_work_list_with_a_clock():
    """A warning with no date on it becomes furniture.

    The declarations the reference run never confirmed are allowed to warn instead of
    failing the run - a gate that fails on its own uncertainty gets switched off, which
    is how the all.txt defect survived. That tolerance is bounded: once the list is a
    month old it is no longer a queue, it is a category, and somebody has to regenerate
    the contract against a newer run or drop the declaration.
    """
    import datetime

    contract_path = ROOT / "docs" / "STAGE_IO_CONTRACT.json"
    if not contract_path.exists():
        pytest.skip("no committed contract")
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    unconfirmed = [
        (s["id"], o["path"])
        for s in contract.get("stages") or []
        for o in s.get("outputs") or []
        if o.get("enforce") == "warn"
    ]
    generated_at = contract.get("generated_at")
    assert generated_at, "the contract must record the day it was generated"
    if not unconfirmed:
        return
    age = (datetime.date.today() - datetime.date.fromisoformat(generated_at)).days
    assert age <= 30, (
        f"{len(unconfirmed)} declarations have been unconfirmed for {age} days. Regenerate "
        f"the contract against a newer run (`python3 scripts/stage_io.py emit --artifact "
        f"<results tree> ...`) or remove the declarations the extractor invented."
    )


# ---------------------------------------------------------------------------
# --strict-handoffs: the handoff edges become fatal
#
# These are the four shapes of "the next stage read what this one did not write".
# Before the flag every one of them was a warning, so a run could not fail for the
# defect the gate exists to catch. The tests below pin each shape and pin the one
# shape that must stay a warning: a read the extractor cannot attribute at all.
# ---------------------------------------------------------------------------

def _tiny_workflow(tmp_path: Path, steps: str) -> Path:
    wf = tmp_path / ".github" / "workflows" / "zero-track-hunter.yml"
    wf.parent.mkdir(parents=True, exist_ok=True)
    wf.write_text(
        "name: t\non: workflow_dispatch\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n"
        + steps,
        encoding="utf-8",
    )
    (tmp_path / "scripts").mkdir(exist_ok=True)
    return wf


def test_strict_handoffs_fails_a_read_no_stage_writes(tmp_path):
    wf = _tiny_workflow(
        tmp_path,
        """\
      - name: "Reader"
        id: s_reader
        run: |
          RD="results/1-1"
          write_phase_status "$RD" "reader" "ok" "done"
          wc -l "$RD/urls/nobody.txt"
""",
    )
    rd = _artifact(
        tmp_path,
        {},
        {"reader": {"phase": "reader", "status": "ok", "detail": "done"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    failures, warnings, _ = stage_io.check_stage_io(rd, contract)
    assert failures == []
    assert any("urls/nobody.txt" in w for w in warnings)

    failures, _warnings, summary = stage_io.check_stage_io(rd, contract, strict_handoffs=True)
    assert any("urls/nobody.txt" in f for f in failures)
    assert summary["strict_handoffs"] is True
    assert summary["handoff_failures"] == 1


def test_strict_handoffs_fails_a_read_of_a_later_stage(tmp_path):
    wf = _tiny_workflow(
        tmp_path,
        """\
      - name: "Reader"
        id: s_reader
        run:
          cat "$RD/urls/later.txt"
      - name: "Writer"
        id: s_writer
        run: |
          RD="results/1-1"
          echo x > "$RD/urls/later.txt"
""",
    )
    rd = _artifact(tmp_path, {"urls/later.txt": b"x\n"})
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    failures, warnings, _ = stage_io.check_stage_io(rd, contract)
    assert not any("urls/later.txt" in f for f in failures)
    assert any("urls/later.txt" in w for w in warnings)

    failures, _warnings, _ = stage_io.check_stage_io(rd, contract, strict_handoffs=True)
    assert any("urls/later.txt" in f and "later in the same run" in f for f in failures)


def test_strict_handoffs_fails_a_handoff_the_producer_left_absent(tmp_path):
    wf = _tiny_workflow(
        tmp_path,
        """\
      - name: "Collect"
        id: s_collect
        run: |
          RD="results/1-1"
          write_phase_status "$RD" "collect" "ok" "done"
          echo "http://b/" > "$RD/urls/katana.txt"
      - name: "Report"
        id: s_report
        run: |
          RD="results/1-1"
          write_phase_status "$RD" "report" "ok" "done"
          wc -l "$RD/urls/katana.txt"
""",
    )
    rd = _artifact(
        tmp_path,
        {},
        {
            "collect": {"phase": "collect", "status": "ok", "detail": "done"},
            "report": {"phase": "report", "status": "ok", "detail": "done"},
        },
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    failures, _warnings, _ = stage_io.check_stage_io(rd, contract)
    assert not any("urls/katana.txt" in f for f in failures)

    failures, _warnings, _ = stage_io.check_stage_io(rd, contract, strict_handoffs=True)
    assert any(
        "s_report" in f and "urls/katana.txt" in f and "read nothing" in f for f in failures
    )


def test_strict_handoffs_fails_a_positive_count_over_a_zero_byte_read(tmp_path):
    wf = _tiny_workflow(
        tmp_path,
        """\
      - name: "Collect"
        id: s_collect
        run: |
          RD="results/1-1"
          echo "http://a/" > "$RD/urls/all.txt"
      - name: "Report"
        id: s_report
        run: |
          RD="results/1-1"
          write_phase_status "$RD" "report" "ok" "urls=5"
          wc -l "$RD/urls/all.txt"
""",
    )
    rd = _artifact(
        tmp_path,
        {"urls/all.txt": b""},
        {"report": {"phase": "report", "status": "ok", "detail": "urls=5"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    failures, _warnings, _ = stage_io.check_stage_io(rd, contract, strict_handoffs=True)
    assert any(
        "s_report" in f and "claims 5" in f and "0 bytes" in f for f in failures
    )


def test_strict_handoffs_does_not_fail_a_read_it_cannot_attribute(tmp_path):
    wf = _tiny_workflow(
        tmp_path,
        """\
      - name: "Reader"
        id: s_reader
        run: |
          RD="results/1-1"
          write_phase_status "$RD" "reader" "ok" "done"
          wc -l "$RD/urls/mystery.txt"
""",
    )
    rd = _artifact(
        tmp_path,
        {"urls/mystery.txt": b"http://a/\n"},
        {"reader": {"phase": "reader", "status": "ok", "detail": "done"}},
    )
    contract = stage_io.build_contract(wf, artifact=rd, run_id="1")
    reader = next(s for s in contract["stages"] if s["id"] == "s_reader")
    inp = next(i for i in reader["inputs"] if i["path"] == "urls/mystery.txt")
    assert inp["kind"] == "writer_unresolved"
    failures, _warnings, _ = stage_io.check_stage_io(rd, contract, strict_handoffs=True)
    assert not any("urls/mystery.txt" in f for f in failures)
