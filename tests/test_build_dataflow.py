"""Offline tests for scripts/build_dataflow.py (data-flow analyzer)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from build_dataflow import (  # noqa: E402
    classify_line,
    classify_text,
    expand_loops,
    extract_from_script,
    _script_dir_aliases,
    scan_workflow,
    to_json,
    main,
)


def test_classify_line_tool_output_is_write():
    reads, writes = classify_line(
        'subfinder -d x -o "$RD/subdomains/subfinder.txt" 2>>"$RD/logs/s.log"'
    )
    assert "subdomains/subfinder.txt" in writes
    assert "logs/s.log" in writes


def test_classify_line_redirect_is_write_and_pipe_input_is_read():
    reads, writes = classify_line(
        'cat "$RD/live/live.txt" | httpx > "$RD/live/verified.txt"'
    )
    assert "live/live.txt" in reads
    assert "live/verified.txt" in writes


def test_classify_line_cp_source_is_read_target_is_write():
    reads, writes = classify_line('cp "$RD/a.txt" "$RD/b.txt"')
    assert "a.txt" in reads
    assert "b.txt" in writes


def test_classify_line_ignores_container_dirs():
    reads, writes = classify_line('mkdir -p "$RD/urls"')
    assert "urls" not in reads and "urls" not in writes


def test_expand_loops_substitutes_variable():
    text = (
        "for src in gau katana; do\n"
        '  cat "$RD/urls/${src}.txt" >> /tmp/m.txt\n'
        "done\n"
    )
    expanded = "\n".join(expand_loops(text))
    assert "urls/gau.txt" in expanded
    assert "urls/katana.txt" in expanded


def test_classify_text_reads_template_paths_via_loop():
    text = (
        "for src in gau katana; do\n"
        '  cat "$RD/urls/${src}.txt" >> /tmp/m.txt\n'
        "done\n"
    )
    reads, writes = classify_text(text)
    assert "urls/gau.txt" in reads
    assert "urls/katana.txt" in reads


def test_script_aliases_and_path_join():
    script = (
        'out_dir = rd / "info_disclosure"\n'
        '(out_dir / "summary.json").write_text("{}")\n'
        '(rd / "triage" / "GATE_0.md").write_text("x")\n'
    )
    aliases = _script_dir_aliases(script)
    assert aliases.get("out_dir") == "info_disclosure"
    reads, writes, globs = extract_from_script(script)
    assert "info_disclosure/summary.json" in writes
    assert "triage/GATE_0.md" in writes


def test_script_glob_consumer():
    script = (
        'phases = rd / "meta" / "phases"\n'
        "for pj in sorted(phases.glob(\"*.json\")):\n"
        "    pass\n"
    )
    reads, writes, globs = extract_from_script(script)
    assert "meta/phases" in globs


def test_scan_synthetic_workflow_gap_detection(tmp_path: Path):
    wf = tmp_path / "wf.yml"
    wf.write_text(
        "jobs:\n"
        "  j:\n"
        "    steps:\n"
        "      - name: producer\n"
        "        run: |\n"
        "          echo hi > \"$RD/urls/all.txt\"\n"
        "      - name: consumer\n"
        "        run: |\n"
        "          cat \"$RD/urls/all.txt\" > \"$RD/urls/used.txt\"\n"
        "      - name: dead-end\n"
        "        run: |\n"
        "          echo x > \"$RD/js/orphan.txt\"\n",
        encoding="utf-8",
    )
    flow = scan_workflow(wf, root=tmp_path)
    dead = {d["file"] for d in flow.dead_outputs}
    assert "js/orphan.txt" in dead
    assert "urls/all.txt" not in dead


def test_report_schema_and_summary(tmp_path: Path):
    wf = tmp_path / "wf.yml"
    wf.write_text("jobs:\n  j:\n    steps: []\n", encoding="utf-8")
    flow = scan_workflow(wf, root=tmp_path)
    report = to_json(flow)
    assert report["schema"] == "bugbountyci.dataflow_graph.v1"
    assert set(report["summary"]) >= {
        "steps_scanned",
        "files_produced",
        "files_consumed",
        "dead_outputs",
        "phantom_inputs",
        "order_violations",
    }


def test_main_self_check():
    assert main(["--self-check"]) == 0
