"""P0 Smart 403: generic SPA / calib match / empty redirect not interesting."""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)

from pipeline.detection.smart_403_engine import is_interesting


def test_empty_redirect_rejected():
    base = {"status": 403, "length": 100, "body_hash": "aaa", "content_type": "text/html"}
    cand = {"status": 308, "length": 0, "body_hash": "bbb", "content_type": "", "location": ""}
    ok, reason = is_interesting(base, cand, None)
    assert ok is False


def test_404_calib_match_rejected():
    base = {"status": 403, "length": 100, "body_hash": "aaa", "content_type": "text/html"}
    cand = {"status": 200, "length": 1700000, "body_hash": "spa1", "content_type": "text/html"}
    calib = {"status": 200, "length": 1699000, "body_hash": "spa1", "content_type": "text/html"}
    ok, reason = is_interesting(base, cand, calib)
    assert ok is False
    assert "calibration" in reason or "SPA" in reason or "404" in reason


def test_status_only_near_calib_rejected():
    # Same size as calibration (±50) with only status change and no len_delta vs baseline
    base = {"status": 403, "length": 5000, "body_hash": "aaa", "content_type": "text/html"}
    cand = {"status": 200, "length": 5000, "body_hash": "xyz", "content_type": "text/html"}
    calib = {"status": 200, "length": 4980, "body_hash": "other", "content_type": "text/html"}
    ok, reason = is_interesting(base, cand, calib)
    assert ok is False, reason
