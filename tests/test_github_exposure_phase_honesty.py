"""R3: GitHub provider ERROR must not become EMPTY_VALID success."""
from __future__ import annotations

import json
from pathlib import Path

import run_github_exposure_slice as gh


def test_401_overall_error(tmp_path, monkeypatch):
    rd = tmp_path / "r"
    (rd / "meta" / "phases").mkdir(parents=True)

    def fake_search(token, query, per_page=5):
        return "ERROR", [], "http_401_bad_token_or_missing_code_search"

    monkeypatch.setattr(gh, "github_search", fake_search)
    reg = {"queries": [{"id": "q1", "q": "test", "family": "x", "hypothesis": "y", "evidence_type": "z"}]}
    reg_path = tmp_path / "reg.json"
    reg_path.write_text(json.dumps(reg))
    summary = gh.run(rd, "example.com", "bad-token", reg_path)
    assert summary["provider_status"] == "ERROR"
    phase = json.loads((rd / "meta" / "phases" / "github_exposure_slice.json").read_text())
    assert phase["status"] == "ERROR"
    recon = json.loads((rd / "meta" / "phases" / "github_recon.json").read_text())
    assert recon["status"] == "ERROR"


def test_completed_zero_is_empty_valid(tmp_path, monkeypatch):
    rd = tmp_path / "r"
    (rd / "meta" / "phases").mkdir(parents=True)

    def fake_search(token, query, per_page=5):
        return "COMPLETED_ZERO", [], "ok"

    monkeypatch.setattr(gh, "github_search", fake_search)
    reg_path = tmp_path / "reg.json"
    reg_path.write_text(json.dumps({"queries": [{"id": "q1", "q": "t", "family": "x", "hypothesis": "y", "evidence_type": "z"}]}))
    summary = gh.run(rd, "example.com", "tok", reg_path)
    assert summary["provider_status"] == "COMPLETED_ZERO"
    phase = json.loads((rd / "meta" / "phases" / "github_exposure_slice.json").read_text())
    assert phase["status"] == "EMPTY_VALID"


def test_no_token_not_configured(tmp_path):
    rd = tmp_path / "r"
    (rd / "meta" / "phases").mkdir(parents=True)
    reg_path = tmp_path / "reg.json"
    reg_path.write_text(json.dumps({"queries": []}))
    summary = gh.run(rd, "example.com", None, reg_path)
    assert summary["provider_status"] == "NOT_CONFIGURED"
    assert json.loads((rd / "meta" / "phases" / "github_recon.json").read_text())["status"] == "NOT_CONFIGURED"
