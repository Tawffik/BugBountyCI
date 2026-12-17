"""A parameter name with no request behind it can never become a finding, and it is not arjun's.

Run 49745194096's `targeted/arjun_params.txt` held 42 lines of the form `[passive] fields` - a bare name, no host, no
route, no value - written by passive_param_harvest.py, while arjun's own two logs were 0 bytes and its phase record read
`{"phase":"arjun","status":"OK","detail":"params=42"}`. Two defects in one file: a measurement nothing can consume, and
a green tick attributed to a tool that produced nothing.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HARVEST = REPO / "scripts" / "passive_param_harvest.py"


def _results(tmp_path, arjun_lines=()):
    rd = tmp_path / "results" / "run"
    (rd / "urls").mkdir(parents=True)
    (rd / "targeted").mkdir(parents=True)
    (rd / "urls" / "query_urls.txt").write_text(
        "https://api.example.com/v1/search?q=x&lang=en\n"
        "https://api.example.com/v1/items?page=2&sort=desc\n"
        "plain_name\n", encoding="utf-8")
    if arjun_lines:
        (rd / "targeted" / "arjun_params.txt").write_text("\n".join(arjun_lines) + "\n", encoding="utf-8")
    return rd


def test_every_harvested_parameter_carries_the_asset_it_came_from(tmp_path):
    rd = _results(tmp_path)
    r = subprocess.run([sys.executable, str(HARVEST), "--results-dir", str(rd)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    rows = [json.loads(l) for l in (rd / "targeted" / "passive_params.jsonl").read_text().splitlines() if l.strip()]
    assert rows, "the harvest wrote no rows"
    assert all(row["host"] for row in rows), rows
    assert {row["param"] for row in rows} >= {"q", "lang", "page", "sort"}, rows
    assert all(row["route"].startswith("/") for row in rows), rows
    # the names-only file the scanner feeds already read is unchanged in shape
    names = (rd / "targeted" / "passive_params.txt").read_text().split()
    assert "q" in names and "plain_name" in names


def test_the_harvest_does_not_write_into_arjuns_file(tmp_path):
    rd = _results(tmp_path, arjun_lines=["[api.example.com] id"])
    before = (rd / "targeted" / "arjun_params.txt").read_text()
    assert subprocess.run([sys.executable, str(HARVEST), "--results-dir", str(rd)]).returncode == 0
    after = (rd / "targeted" / "arjun_params.txt").read_text()
    assert before == after, "another stage's names were appended to arjun's file"
    assert "[passive]" not in after


def test_the_harvest_writes_its_own_phase_record(tmp_path):
    rd = _results(tmp_path)
    assert subprocess.run([sys.executable, str(HARVEST), "--results-dir", str(rd)]).returncode == 0
    phase = json.loads((rd / "meta" / "phases" / "passive_params.json").read_text())
    assert phase["phase"] == "passive_params"
    assert phase["status"] == "ok"
    assert "with_asset=" in phase["detail"]


def test_arjuns_record_is_arjuns_own_count_and_says_when_it_produced_nothing():
    """The workflow has to record arjun's count before the harvest runs, and say `empty` rather than OK."""
    wf = (REPO / ".github" / "workflows" / "zero-track-hunter.yml").read_text()
    arjun = wf[wf.index("# --- Arjun (hidden params"):]
    arjun = arjun[:arjun.index("phase_statement \"$RD\" \"early_scanners\"")]
    assert 'grep -c . "$RD/targeted/arjun_params.txt"' in arjun, "arjun's count is not its own file's line count"
    assert arjun.index("arjun_n=") < arjun.index("python3 scripts/passive_param_harvest.py"), \
        "arjun's count must be taken before the passive harvest runs"
    # the YAML escapes its quotes, so match the sentence the record carries rather than a quoted literal
    assert "produced no parameter" in arjun, "a stage that ran and produced nothing must say so"
