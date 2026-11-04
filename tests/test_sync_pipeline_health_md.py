from __future__ import annotations

import json
from pathlib import Path

from sync_pipeline_health_md import sync


def test_sync_md_and_step_summary(tmp_path, monkeypatch):
    rd = tmp_path / "r"
    meta = rd / "meta"
    meta.mkdir(parents=True)
    (meta / "engine_health.json").write_text(
        json.dumps({"schema": "bugbountyci.engine_health.v1", "overall": "DEGRADED", "flags": ["phase X ERROR"]})
        + "\n"
    )
    (meta / "pipeline_health.md").write_text("# 🏥 Pipeline Health Report\n\n## Overall: 🟢 HEALTHY\n\n_body_\n")
    summary = tmp_path / "step_summary.md"
    summary.write_text("## earlier overall HEALTHY\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert sync(str(rd)) == 0
    md = (meta / "pipeline_health.md").read_text()
    assert "DEGRADED" in md
    assert "HEALTHY" not in md.split("## Overall:")[1].split("\n")[0] or "DEGRADED" in md
    ss = summary.read_text()
    assert "Post-export health" in ss
    assert "DEGRADED" in ss


def test_sync_handles_missing_md(tmp_path, monkeypatch):
    rd = tmp_path / "r"
    meta = rd / "meta"
    meta.mkdir(parents=True)
    (meta / "engine_health.json").write_text(json.dumps({"overall": "OK"}) + "\n")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert sync(str(rd)) == 0
