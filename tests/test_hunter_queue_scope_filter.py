from pipeline.detection.hunter_queue_builder import _filter_oos_and_demote


def test_drops_vimeo_when_target_cloudinary():
    entries = [
        {"target": "https://vimeo.com/.env", "priority_class": "HIGH_SIGNAL", "classification": "HIGH_SIGNAL", "reason": "x"},
        {"target": "https://api.cloudinary.com/v1/x", "priority_class": "LEAD", "classification": "LEAD", "reason": "y"},
    ]
    out = _filter_oos_and_demote(entries, "/tmp", "cloudinary.com")
    assert len(out) == 1
    assert "cloudinary.com" in out[0]["target"]


def test_demotes_admin_login():
    entries = [
        {"target": "https://admin.example.com/login", "priority_class": "LEAD", "classification": "LEAD", "reason": "200"},
    ]
    out = _filter_oos_and_demote(entries, "/tmp", "example.com")
    assert out[0]["priority_class"] == "RESEARCH_CONTEXT"
