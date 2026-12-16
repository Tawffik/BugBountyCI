"""The base a JavaScript path was observed against, and the rule that refuses a row nobody can check.

Two defects, both measured on 2026-12-16 against the four committed handoffs:

  js_deep/linkfinder_normalized.jsonl carried no base, so a relative path lifted out of a bundle inherited whatever
  host the next stage guessed - export_sra_handoff.py used the target's apex - and twelve rows in doctolib's handoff
  point at `/mss-msg-services/...` routes on `doctolib.fr` that no bundle was ever shown to serve.

  1,228 of the 1,240 endpoint rows in those four handoffs cite `detection/parameter_intelligence.json`, a file no
  repository holds, so nothing downstream can check any of them.

Nothing here reaches a network, a target or a programme: every host is under the reserved `.invalid` TLD.
"""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import normalize_linkfinder  # noqa: E402
import export_sra_handoff  # noqa: E402


def _linkfinder(tmp_path, lines):
    src = tmp_path / "linkfinder_endpoints.txt"
    src.write_text("\n".join(lines) + "\n")
    return src


def _rows(tmp_path):
    out = tmp_path / "results" / "js_deep" / "linkfinder_normalized.jsonl"
    return [json.loads(l) for l in out.read_text().splitlines() if l.strip()]


def test_the_extractor_records_the_base_of_the_bundle_the_path_was_found_in(tmp_path):
    src = _linkfinder(tmp_path, ["[https://app.fixture.invalid/static/app.js] /api/v2/users"])
    normalize_linkfinder.normalize_file(str(src), str(tmp_path / "results"), "fixture.invalid")
    row = _rows(tmp_path)[0]
    assert row["base"] == "https://app.fixture.invalid", row
    assert row["base_from"] == "source_js"
    assert row["classification"] == "API_ROUTE"


def test_a_bundle_named_without_a_scheme_records_base_null(tmp_path):
    src = _linkfinder(tmp_path, ["[app.js] /api/v2/users"])
    normalize_linkfinder.normalize_file(str(src), str(tmp_path / "results"), "fixture.invalid")
    row = _rows(tmp_path)[0]
    assert row["base"] is None, row
    assert row["base_from"] is None


def test_an_absolute_url_records_its_own_origin(tmp_path):
    src = _linkfinder(tmp_path, ["https://api.fixture.invalid/v1/things"])
    normalize_linkfinder.normalize_file(str(src), str(tmp_path / "results"), "fixture.invalid")
    row = _rows(tmp_path)[0]
    assert row["base"] == "https://api.fixture.invalid", row
    assert row["base_from"] == "raw_value"


def _results_dir(tmp_path, linkfinder_rows=None):
    rd = tmp_path / "results"
    (rd / "meta").mkdir(parents=True)
    (rd / "meta" / "recon_export.json").write_text(json.dumps(
        {"schema": "bugbountyci.recon_export.v1", "target": "fixture.invalid", "run_id": "t1"}))
    (rd / "meta" / "target_profile.json").write_text(json.dumps(
        {"schema": "bugbountyci.target_profile.v1", "target": "fixture.invalid", "technologies": []}))
    for name in ("urls.jsonl", "parameters.jsonl", "relationships.jsonl", "endpoints.jsonl", "hosts.jsonl"):
        (rd / "meta" / name).write_text("")
    if linkfinder_rows is not None:
        (rd / "js_deep").mkdir()
        (rd / "js_deep" / "linkfinder_normalized.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in linkfinder_rows))
    return rd


def test_the_handoff_carries_the_base_and_marks_a_relative_path_untestable(tmp_path):
    rd = _results_dir(tmp_path, [
        {"classification": "API_ROUTE", "raw_value": "/api/v2/users", "source_js":
            "https://app.fixture.invalid/static/app.js", "base": "https://app.fixture.invalid",
         "base_from": "source_js", "resolved_url": None},
        {"classification": "API_ROUTE", "raw_value": "/api/v3/orders", "source_js": "app.js",
         "base": None, "base_from": None, "resolved_url": None},
    ])
    doc = export_sra_handoff.build_handoff(str(rd))
    rows = {r["path"]: r for r in doc["endpoints"]}
    with_base = rows["/api/v2/users"]
    assert with_base["base"] == "https://app.fixture.invalid"
    assert with_base["host"] == "app.fixture.invalid"
    assert with_base["testable"] is True
    without = rows["/api/v3/orders"]
    assert without["base"] is None
    assert without["host"] == "", "a row with no base must not inherit the target's apex"
    assert without["testable"] is False


def test_a_row_whose_provenance_file_is_absent_is_refused_and_counted(tmp_path):
    rd = _results_dir(tmp_path)
    (rd / "meta" / "endpoints.jsonl").write_text(json.dumps({
        "endpoint": "https://fixture.invalid/v1/x",
        "provenance": "detection/parameter_intelligence.json"}) + "\n")
    doc = export_sra_handoff.build_handoff(str(rd))
    assert [r for r in doc["endpoints"] if "parameter_intelligence" in str(r.get("provenance"))] == []
    assert any("refused" in l and "parameter_intelligence" in l for l in doc["limitations"]), doc["limitations"]


def test_a_row_whose_provenance_file_is_present_is_kept(tmp_path):
    rd = _results_dir(tmp_path)
    (rd / "detection").mkdir()
    (rd / "detection" / "parameter_intelligence.json").write_text("{}")
    (rd / "meta" / "endpoints.jsonl").write_text(json.dumps({
        "endpoint": "https://fixture.invalid/v1/x",
        "provenance": "detection/parameter_intelligence.json"}) + "\n")
    doc = export_sra_handoff.build_handoff(str(rd))
    assert [r for r in doc["endpoints"] if "parameter_intelligence" in str(r.get("provenance"))]
    assert not any("refused" in l for l in doc["limitations"]), doc["limitations"]


def test_the_audit_counts_with_the_same_rule_the_writer_uses(tmp_path):
    rd = _results_dir(tmp_path)
    handoff = {"schema": "bugbountyci.sra_handoff.v1", "endpoints": [
        {"method": "GET", "path": "/a", "host": "fixture.invalid", "base": None, "testable": False,
         "auth_required": None, "parameters": [], "provenance": "detection/parameter_intelligence.json"},
        {"method": "GET", "path": "/b", "host": "fixture.invalid", "base": None, "testable": False,
         "auth_required": None, "parameters": [], "provenance": "detection/parameter_intelligence.json"},
        {"method": "GET", "path": "/c", "host": "fixture.invalid", "base": None, "testable": False,
         "auth_required": None, "parameters": [], "provenance": "meta/recon_export.json"},
        {"method": "GET", "path": "/d", "host": "fixture.invalid", "base": None, "testable": False,
         "auth_required": None, "parameters": []},
    ]}
    path = tmp_path / "handoff.json"
    path.write_text(json.dumps(handoff))
    res = export_sra_handoff.audit_handoff(str(path), [str(rd)])
    assert res["rows"] == 4
    assert res["refused"] == 2
    assert res["unprovenanced"] == 1
    assert res["by_provenance"]["meta/recon_export.json"]["present"] == 1
    assert export_sra_handoff.provenance_present("detection/parameter_intelligence.json", [str(rd)]) is False
