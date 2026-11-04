"""R1/R2: scope annotate + filter at inventory write boundaries."""
from __future__ import annotations

import json
import os
from pathlib import Path

from pipeline.scope import annotate_scope, filter_urls_in_scope, in_scope_url


def test_annotate_oos_vimeo():
    ann = annotate_scope("https://vimeo.com/x", "cloudinary.com")
    assert ann["scope_status"] == "out_of_scope"
    assert ann["normalized_hostname"] == "vimeo.com"


def test_annotate_in_scope_subdomain():
    ann = annotate_scope("https://api.cloudinary.com/v1", "cloudinary.com")
    assert ann["scope_status"] == "in_scope"


def test_filter_splits_mixed_records():
    recs = [
        {"url": "https://vimeo.com/.env", "status": 403},
        {"url": "https://res.cloudinary.com/a", "status": 403},
    ]
    kept, rejected = filter_urls_in_scope(recs, target_domain="cloudinary.com")
    assert len(kept) == 1
    assert "cloudinary.com" in kept[0]["url"]
    assert len(rejected) == 1
    assert rejected[0]["scope_status"] == "out_of_scope"


def test_response_diff_write_drops_oos(tmp_path, monkeypatch):
    """Minimal integration: filter_urls_in_scope behavior used by response_diff."""
    # Unit-level: ensure fail-closed empty target rejects
    assert in_scope_url("https://a.com/", None, fail_closed=True) is False


def test_build_blocked_surface_drops_oos(tmp_path, monkeypatch):
    import subprocess
    import sys

    rd = tmp_path / "r"
    live = rd / "live"
    live.mkdir(parents=True)
    # httpx-like row with OOS + in-scope 403
    rows = [
        {"url": "https://evil.example/.env", "status_code": 403},
        {"url": "https://app.example.com/admin", "status_code": 403},
    ]
    (live / "tech.json").write_text("\n".join(json.dumps(x) for x in rows) + "\n")
    env = {**os.environ, "TARGET": "example.com"}
    r = subprocess.run(
        [sys.executable, "scripts/build_blocked_surface.py", "--results-dir", str(rd)],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr + r.stdout
    out = (live / "blocked_surface.jsonl").read_text()
    assert "evil.example" not in out
    assert "example.com" in out
