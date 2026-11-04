from pipeline.detection.pattern_predictor import PathPrediction
from pipeline.detection.engine import Candidate, Evidence
from pipeline.detection.hunter_queue_builder import _filter_oos_and_demote


def test_prediction_is_generated():
    d = PathPrediction(path="/invoices/{id}/pay", evidence={}).to_dict()
    assert d["discovery_status"] == "GENERATED"


def test_evidence_dict_has_scope_when_target_set(monkeypatch):
    monkeypatch.setenv("TARGET", "example.com")
    c = Candidate(target="https://api.example.com/x", engine="test", evidence_sources=[])
    ev = Evidence(candidate=c, classification="LEAD", reason="t")
    d = ev.to_dict()
    assert d.get("scope_status") == "in_scope"
    c2 = Candidate(target="https://evil.com/x", engine="test", evidence_sources=[])
    ev2 = Evidence(candidate=c2, classification="LEAD", reason="t")
    assert ev2.to_dict().get("scope_status") == "out_of_scope"


def test_hunter_demotes_generated():
    entries = [{
        "target": "https://example.com/pred",
        "priority_class": "LEAD",
        "classification": "LEAD",
        "reason": "x",
        "discovery_status": "GENERATED",
    }]
    out = _filter_oos_and_demote(entries, "/tmp", "example.com")
    assert out[0]["priority_class"] == "RESEARCH_CONTEXT"
