"""The generated scope authority: what it must always be true of.

These tests do not need the bounty-targets checkout. They read the committed authority and check the
two properties the build exists to guarantee, then run the build against a fixture record to prove the
gate still bites when a record stops naming a pattern.
"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scope"))

import scope_build  # noqa: E402

AUTHORITY = ROOT / "scope" / "authoritative_scope.yaml"


def load():
    with open(AUTHORITY, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_authority_says_it_is_generated():
    text = AUTHORITY.read_text(encoding="utf-8")
    assert text.splitlines()[0].startswith("# AUTHORITATIVE SCOPE - GENERATED FILE")
    assert "DO NOT HAND-EDIT" in text.splitlines()[0].upper() or "DO NOT HAND-EDIT" in text[:400].upper()


def test_approvals_file_says_how_to_edit_it():
    text = (ROOT / "scope" / "approvals.yaml").read_text(encoding="utf-8")
    assert text.startswith("# The owner's approvals"), "approvals.yaml lost its header"
    assert "scripts/scope_build.py" in text[:600]


def test_not_approved_programmes_enable_nothing():
    doc = load()
    for prog in doc["programs"]:
        if prog.get("approved") or prog.get("status") == "fixture":
            continue
        assert prog.get("in_scope") == [], prog["id"]
        assert prog.get("live") is False, prog["id"]
        assert prog.get("note"), "%s: a refused programme must say why it is refused" % prog["id"]


def test_every_enabled_pattern_is_named_by_its_record_or_an_exception():
    doc = load()
    for prog in doc["programs"]:
        if not prog.get("approved"):
            continue
        record_hosts = prog.get("record_hosts") or []
        exceptions = {e["pattern"] for e in prog.get("exceptions") or []}
        if not record_hosts:
            continue
        for entry in prog.get("in_scope") or []:
            pattern = entry["pattern"]
            assert pattern in exceptions or scope_build.named_by(pattern, record_hosts), (
                "%s: %s is enabled and its record does not name it" % (prog["id"], pattern))


def test_an_exception_carries_a_reason_and_a_decision():
    doc = load()
    for prog in doc["programs"]:
        for entry in prog.get("exceptions") or []:
            assert entry.get("reason"), (prog["id"], entry)
            assert entry.get("owner_decision") in ("pending", "accepted"), (prog["id"], entry)


def test_every_record_the_build_read_is_present_as_a_programme():
    doc = load()
    named = set()
    for prog in doc["programs"]:
        named.update(prog.get("records") or [])
    assert doc["generated"]["records_read"] >= len(named)


def _fixture(tmp_path, host):
    rec = tmp_path / "records" / "demo"
    rec.mkdir(parents=True)
    (rec / "scope.json").write_text(
        '{"slug": "demo", "in_scope_hosts": ["%s"], "assets": []}' % host, encoding="utf-8")
    approvals = {
        "version": 1,
        "default_max_risk_tier": "active_safe",
        "programs": [{
            "id": "demo", "approved": True, "records": ["demo"], "records_missing": [],
            "enabled": [{"pattern": "demo.example", "note": ""}], "excluded": [], "exceptions": [],
            "rate_limit_rps": 2, "required_headers": [],
        }],
    }
    path = tmp_path / "approvals.yaml"
    path.write_text(yaml.safe_dump(approvals, sort_keys=False), encoding="utf-8")
    return path, tmp_path / "records"


def test_build_passes_when_the_record_names_the_pattern(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    doc, findings, _ = scope_build.build(str(approvals), str(records))
    assert findings == []
    prog = doc["programs"][0]
    assert prog["rate_limit_rps"] == 2, "pacing must survive the build untouched"
    assert prog["in_scope"][0]["pattern"] == "demo.example"


def test_build_reports_a_pattern_the_record_stops_naming(tmp_path):
    approvals, records = _fixture(tmp_path, "other.example")
    doc, findings, _ = scope_build.build(str(approvals), str(records))
    assert findings, "a pattern the record does not name must be a finding, not a silence"
    assert "demo.example" in findings[0]
    assert doc["programs"][0]["not_enabled_from_record"] == ["other.example"]


def test_a_record_that_names_no_host_is_marked_unverifiable(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    (records / "demo" / "scope.json").write_text(
        '{"slug": "demo", "in_scope_hosts": [], "assets": [{"covers": "the whole product"}]}',
        encoding="utf-8")
    doc, _findings, _ = scope_build.build(str(approvals), str(records))
    assert doc["programs"][0]["verification"] == "unverifiable_from_record"


def test_build_is_deterministic(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    a, _f1, _r1 = scope_build.build(str(approvals), str(records))
    b, _f2, _r2 = scope_build.build(str(approvals), str(records))
    assert a == b
