from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "tls_san_enrich.py"


def test_tls_san_missing_tool_or_empty(tmp_path: Path):
    live = tmp_path / "live"
    live.mkdir()
    (live / "ports.txt").write_text("10.0.0.1:443\n")
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--results-dir", str(tmp_path), "--target", "example.com", "--timeout", "5"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    s = json.loads((tmp_path / "meta" / "tls_san_summary.json").read_text())
    assert s["ips_considered"] >= 1
    assert s["mode"] in ("tlsx", "tlsx_missing", "empty_ips")
    assert (tmp_path / "subdomains" / "tls_sans.txt").is_file()
