from pipeline.detection.ssrf_engine import SSRFEngine

def test_ssrf_skips_oos_endpoint():
    pm = {
        "endpoints": [
            {"endpoint": "https://vimeo.com/oembed", "parameters": [{"name": "url", "sources": ["x"]}]},
            {"endpoint": "https://api.cloudinary.com/v1/fetch", "parameters": [{"name": "url", "sources": ["x"]}]},
        ]
    }
    eng = SSRFEngine(prober=lambda u: None, parameter_map=pm, max_candidates=20)
    cands = eng.generate_candidates({"target": "cloudinary.com"}, {"url": 1})
    urls = [c.target for c in cands]
    assert any("cloudinary.com" in u for u in urls)
    assert not any("vimeo.com" in u for u in urls)
