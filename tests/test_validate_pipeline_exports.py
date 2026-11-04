"""validate_pipeline_exports must scan all JSONL rows, not only the first 3."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "validate_pipeline_exports.py"


def _minimal_rd(tmp_path: Path) -> Path:
    rd = tmp_path / "results"
    meta = rd / "meta"
    meta.mkdir(parents=True)
    (meta / "engine_health.json").write_text(
        json.dumps({"schema": "bugbountyci.engine_health.v1", "overall": "OK"}) + "\n"
    )
    (meta / "target_profile.json").write_text(
        json.dumps({"schema": "bugbountyci.target_profile.v1", "target": "example.com"}) + "\n"
    )
    (meta / "vocabulary.json").write_text(json.dumps({"schema": "bugbountyci.vocabulary.v1", "terms": []}) + "\n")
    (meta / "response_clusters.json").write_text(
        json.dumps({"schema": "bugbountyci.response_clusters.v1", "clusters": []}) + "\n"
    )
    (meta / "recon_export.json").write_text(json.dumps({"schema": "bugbountyci.recon_export.v1"}) + "\n")
    for name, schema in [
        ("hosts.jsonl", None),
        ("observations.jsonl", "bugbountyci.observation.v1"),
        ("urls.jsonl", "bugbountyci.url.v1"),
        ("endpoints.jsonl", "bugbountyci.endpoint.v1"),
        ("parameters.jsonl", "bugbountyci.parameter.v1"),
        ("relationships.jsonl", "bugbountyci.relationship.v1"),
    ]:
        rows = []
        for i in range(5):
            row = {"id": i}
            if schema:
                row["schema"] = schema
            rows.append(json.dumps(row))
        (meta / name).write_text("\n".join(rows) + "\n")
    return rd


def test_ok_on_valid_full_jsonl(tmp_path):
    rd = _minimal_rd(tmp_path)
    r = subprocess.run([sys.executable, str(SCRIPT), str(rd)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OK" in r.stdout


def test_detects_bad_row_beyond_third(tmp_path):
    rd = _minimal_rd(tmp_path)
    # Corrupt 5th line of urls (old validator only checked i<3)
    lines = (rd / "meta" / "urls.jsonl").read_text().splitlines()
    lines[4] = "{not-json"
    (rd / "meta" / "urls.jsonl").write_text("\n".join(lines) + "\n")
    r = subprocess.run([sys.executable, str(SCRIPT), str(rd)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1, r.stdout
    assert "PARSE_ROWS" in r.stdout or "FAIL" in r.stdout


def test_detects_wrong_schema_on_later_row(tmp_path):
    rd = _minimal_rd(tmp_path)
    lines = (rd / "meta" / "observations.jsonl").read_text().splitlines()
    lines[3] = json.dumps({"schema": "wrong.schema", "id": 99})
    (rd / "meta" / "observations.jsonl").write_text("\n".join(lines) + "\n")
    r = subprocess.run([sys.executable, str(SCRIPT), str(rd)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert "SCHEMA_ROWS" in r.stdout
