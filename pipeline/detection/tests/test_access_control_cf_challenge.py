"""A Cloudflare challenge is an edge response, not an access-control differential.

Found on Doctolib (run 41235828335, programmes/doctolib/recon/extracted/detection/hunter_queue.md): seven HIGH_SIGNAL
access-control entries on partners-staging.doctolib.fr whose evidence line reads

    status 429 != blocked-baseline 401; length differs by 134343 bytes from blocked-baseline; stable across 2 replays
    with substantial endpoint-specific content — HIGH_SIGNAL

The 134 KB was the Cloudflare challenge page and the 429 was the WAF throttling the scanner; the response carried
`cf-mitigated: challenge`, and the same body came back on a path that does not exist. Status and length both change when
a challenge is served, so every Cloudflare-fronted programme produced HIGH_SIGNAL this way.

The numbers below are that response's, not a synthetic pair.
"""
from __future__ import annotations

from pipeline.detection.access_control_engine import AccessControlEngine, Candidate

# The real shapes: a 574-byte 401 block page, and a 134,564-byte challenge served with 429.
BASELINE = {"status": 401, "length": 574, "content_type": "text/html"}
CHALLENGE_429 = {"status": 429, "length": 134564, "content_type": "text/html",
                 "headers": {"cf-mitigated": "challenge", "server": "cloudflare", "content-type": "text/html"}}
CHALLENGE_200 = {"status": 200, "length": 134564, "content_type": "text/html",
                 "headers": {"cf-mitigated": "challenge", "server": "cloudflare"}}
GENUINE_JSON = {"status": 200, "length": 134564, "content_type": "application/json",
                "headers": {"server": "nginx"}}


def _engine(probe_result):
    eng = AccessControlEngine(results_dir="/nonexistent", prober=lambda url: probe_result)
    cand = Candidate(target="https://partners-staging.doctolib.fr/rspack/create%3f", engine=eng.name,
                     evidence_sources=["smart-fuzzing/response_diffs.json"],
                     metadata={"original_url": "https://partners-staging.doctolib.fr/rspack/create", "baseline": BASELINE})
    return eng, cand


def test_a_cf_mitigated_challenge_is_never_a_lead():
    eng, cand = _engine(CHALLENGE_429)
    ev = eng.detect(cand)
    assert ev.classification == "NOISE", ev.reason
    assert "challenge" in ev.reason.lower()


def test_a_challenge_served_with_200_is_never_a_lead():
    eng, cand = _engine(CHALLENGE_200)
    ev = eng.detect(cand)
    assert ev.classification == "NOISE", ev.reason


def test_a_challenge_never_reaches_high_signal_through_verify():
    eng, cand = _engine(CHALLENGE_429)
    ev = eng.verify(eng.detect(cand))
    assert ev.classification != "HIGH_SIGNAL", ev.reason
    assert ev.classification == "NOISE", ev.reason


def test_a_real_json_differential_is_still_a_lead():
    # The guard must not swallow the signal it exists to protect: no challenge header, structured body, big delta.
    eng, cand = _engine(GENUINE_JSON)
    ev = eng.detect(cand)
    assert ev.classification == "LEAD", ev.reason
