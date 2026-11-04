import os
from pipeline.detection.open_redirect_engine import OpenRedirectEngine
from pipeline.detection.ssrf_engine import SSRFEngine


def test_open_redirect_empty_target_no_candidates(monkeypatch):
    monkeypatch.delenv("TARGET", raising=False)
    eng = OpenRedirectEngine(parameter_map={
        "endpoints": [{"endpoint": "https://x.com/out", "parameters": ["redirect"]}]
    })
    assert eng.generate_candidates({}, {}) == []


def test_ssrf_empty_target_no_candidates(monkeypatch):
    monkeypatch.delenv("TARGET", raising=False)
    eng = SSRFEngine(parameter_map={
        "endpoints": [{"endpoint": "https://x.com/fetch", "parameters": [{"name": "url", "sources": ["js"]}]}]
    })
    assert eng.generate_candidates({}, {}) == []


def test_ssrf_oos_endpoint_dropped(monkeypatch):
    monkeypatch.setenv("TARGET", "example.com")
    eng = SSRFEngine(parameter_map={
        "endpoints": [
            {"endpoint": "https://evil.com/fetch", "parameters": [{"name": "url", "sources": ["js"]}]},
            {"endpoint": "https://api.example.com/fetch", "parameters": [{"name": "url", "sources": ["js"]}]},
        ]
    })
    cands = eng.generate_candidates({}, {})
    assert all("example.com" in c.target for c in cands)
    assert not any("evil.com" in c.target for c in cands)
