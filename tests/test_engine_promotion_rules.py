"""The two promotion rules that produced 31 leads out of 31 artifacts on run 49923903214.

Measured then (`docs/MEASUREMENT-2026-12-17-engine-leads.md`): 2 access-control LEADs compared a 400 against a 403,
and 28 of the 29 ssrf LEADs compared a 403 with a 429. Both are differences between two answers that say "no", and the
engine called them leads. These tests hold the two cases beside a real one, so the fix cannot pass by muting the
engine.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from pipeline.detection.access_control_engine import AccessControlEngine  # noqa: E402
from pipeline.detection.engine import Candidate  # noqa: E402
from pipeline.detection.ssrf_engine import SSRFEngine  # noqa: E402


def _ac(response, baseline):
    eng = AccessControlEngine(results_dir=str(REPO), prober=lambda url: response, max_endpoints=1)
    cand = Candidate(target="https://a.example//..%2f", engine="access-control-v1",
                     metadata={"original_url": "https://a.example//..%2f", "baseline": baseline})
    return eng.detect(cand)


def test_a_rejection_against_a_rejection_is_noise():
    ev = _ac({"status": 400, "length": 148, "content_type": "text/html"},
             {"status": 403, "length": 237465, "content_type": "text/html"})
    assert ev.classification == "NOISE", (ev.classification, ev.reason)
    assert "rejection compared with a rejection" in ev.reason


def test_a_real_bypass_candidate_still_becomes_a_lead():
    # the positive control: a 200 with a body, against a 403 baseline, is still a LEAD
    ev = _ac({"status": 200, "length": 4000, "content_type": "application/json"},
             {"status": 403, "length": 200, "content_type": "text/html"})
    assert ev.classification == "LEAD", (ev.classification, ev.reason)


def test_a_rate_limited_answer_is_not_an_ssrf_signal():
    base = {"status": 403, "elapsed_ms": 60, "body": ""}
    throttled = {"status": 429, "elapsed_ms": 40, "body": ""}

    def prober(url):
        # the baseline canary is a never-resolving host; every internal payload comes back rate limited
        return base if "never" in url or "invalid" in url else throttled

    eng = SSRFEngine(prober=prober)
    cand = Candidate(target="https://a.example/?u={PAYLOAD}", engine="ssrf-v1",
                     metadata={"parameter": "u", "original_url": "https://a.example/?u={PAYLOAD}"})
    ev = eng.detect(cand)
    assert ev.classification == "NOISE", (ev.classification, ev.reason)
    assert "429" in ev.reason and "rate limit" in ev.reason, ev.reason
