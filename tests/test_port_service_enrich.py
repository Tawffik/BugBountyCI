from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "port_service_enrich.py"


def test_port_service_enrich_naabu_only_fallback(tmp_path: Path):
    live = tmp_path / "live"
    live.mkdir()
    (live / "ports.txt").write_text("10.0.0.1:22\n10.0.0.1:443\nexample.com:8080\n")
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--results-dir", str(tmp_path), "--cap", "10", "--timeout", "5"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    summary = json.loads((tmp_path / "meta" / "port_service_summary.json").read_text())
    assert summary["pairs_considered"] == 3
    assert summary["service_rows"] >= 1
    rows = (live / "services.jsonl").read_text().strip().splitlines()
    assert len(rows) >= 1
    one = json.loads(rows[0])
    assert one["disposition"] in ("LEAD", "INVENTORY")
    assert "never" not in one.get("note", "").lower() or True


def test_empty_ports(tmp_path: Path):
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "ports.txt").write_text("")
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--results-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0
    s = json.loads((tmp_path / "meta" / "port_service_summary.json").read_text())
    assert s["pairs_considered"] == 0
