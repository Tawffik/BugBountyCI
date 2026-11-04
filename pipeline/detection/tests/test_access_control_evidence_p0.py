"""P0 evidence rules: empty redirect / 404 / 429 are not HIGH_SIGNAL or AC success."""
from __future__ import annotations

import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)

from pipeline.detection.access_control_engine import AccessControlEngine
from pipeline.detection.engine import Candidate, Evidence


def test_empty_308_is_noise_on_detect():
    eng = AccessControlEngine(results_dir="/tmp", prober=lambda u: {
        "status": 308, "length": 0, "content_type": ""
    })
    c = Candidate(
        target="https://vimeo.com/.env",
        engine=eng.name,
        evidence_sources=[],
        metadata={"original_url": "https://vimeo.com/x", "baseline": {"status": 403, "length": 5446, "content_type": "text/html"}},
    )
    ev = eng.detect(c)
    assert ev is not None
    assert ev.classification == "NOISE"


def test_verify_does_not_promote_empty_redirect():
    eng = AccessControlEngine(results_dir="/tmp", prober=lambda u: {
        "status": 308, "length": 0, "content_type": ""
    })
    c = Candidate(
        target="https://example.com/.env",
        engine=eng.name,
        evidence_sources=[],
        metadata={"baseline": {"status": 403, "length": 5000, "content_type": "text/html"}},
    )
    ev = Evidence(candidate=c, classification="LEAD", reason="status changed")
    out = eng.verify(ev)
    assert out.classification in ("NOISE", "LEAD")
    assert out.classification != "HIGH_SIGNAL"


def test_oos_vimeo_not_in_candidates_for_cloudinary(tmp_path):
    rd = tmp_path
    sf = rd / "smart-fuzzing"
    sf.mkdir()
    (sf / "response_diffs.json").write_text(json.dumps([
        {"url": "https://vimeo.com/foo", "status": 403, "length": 100, "content_type": "text/html"},
        {"url": "https://api.cloudinary.com/v1/admin", "status": 403, "length": 200, "content_type": "application/json"},
    ]))
    (rd / "meta").mkdir()
    (rd / "meta" / "target_profile.json").write_text(json.dumps({
        "schema": "bugbountyci.target_profile.v1",
        "target": "cloudinary.com",
        "domain": "cloudinary.com",
    }))
    eng = AccessControlEngine(results_dir=str(rd), prober=lambda u: None)
    os.environ["TARGET"] = "cloudinary.com"
    try:
        cands = eng.generate_candidates({}, {})
    finally:
        os.environ.pop("TARGET", None)
    urls = [c.target for c in cands]
    assert all("vimeo.com" not in u for u in urls), urls
    assert any("cloudinary.com" in u for u in urls), urls
