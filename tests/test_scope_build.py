"""The generated scope authority: what it must always be true of.

These tests do not need the bounty-targets checkout. They read the committed authority and check the
two properties the build exists to guarantee, then run the build against a fixture record to prove the
gate still bites when a record stops naming a pattern.
"""
import os
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scope"))

import scope_build  # noqa: E402

DATA = os.environ.get("BB_SCOPE_DATA")
needs_data = pytest.mark.skipif(
    not DATA,
    reason="BB_SCOPE_DATA is not set: the scope records live outside this repository")
AUTHORITY = Path(DATA) / "authoritative_scope.yaml" if DATA else None


def load():
    with open(AUTHORITY, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@needs_data
def test_authority_says_it_is_generated():
    text = AUTHORITY.read_text(encoding="utf-8")
    assert text.splitlines()[0].startswith("# AUTHORITATIVE SCOPE - GENERATED FILE")
    assert "DO NOT HAND-EDIT" in text.splitlines()[0].upper() or "DO NOT HAND-EDIT" in text[:400].upper()


@needs_data
def test_approvals_file_says_how_to_edit_it():
    text = (Path(DATA) / "approvals.yaml").read_text(encoding="utf-8")
    assert text.startswith("# The owner's approvals"), "approvals.yaml lost its header"
    assert "scripts/scope_build.py" in text[:600]


@needs_data
def test_not_approved_programmes_enable_nothing():
    doc = load()
    for prog in doc["programs"]:
        if prog.get("approved") or prog.get("status") == "fixture":
            continue
        assert prog.get("in_scope") == [], prog["id"]
        assert prog.get("live") is False, prog["id"]
        assert prog.get("note"), "%s: a refused programme must say why it is refused" % prog["id"]


@needs_data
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


@needs_data
def test_an_exception_carries_a_reason_and_a_decision():
    doc = load()
    for prog in doc["programs"]:
        for entry in prog.get("exceptions") or []:
            assert entry.get("reason"), (prog["id"], entry)
            assert entry.get("owner_decision") in ("pending", "accepted"), (prog["id"], entry)


@needs_data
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


@needs_data
def test_build_passes_when_the_record_names_the_pattern(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    doc, findings, _ = scope_build.build(str(approvals), str(records))
    assert findings == []
    prog = doc["programs"][0]
    assert prog["rate_limit_rps"] == 2, "pacing must survive the build untouched"
    assert prog["in_scope"][0]["pattern"] == "demo.example"


@needs_data
def test_build_carries_the_rate_basis_the_words_and_the_automation_verdict(tmp_path):
    """A number without its basis cannot be told from the estate default, and unread from none published."""
    approvals, records = _fixture(tmp_path, "demo.example")
    doc = yaml.safe_load(approvals.read_text(encoding="utf-8"))
    prog = doc["programs"][0]
    prog.pop("rate_limit_rps")
    prog.update({
        "rate_limit_basis": "none_published",
        "rate_limit_quote": "Do not DDoS or otherwise disrupt, interrupt or degrade our services.",
        "rate_limit_as_of": "2026-12-17",
        "automation": "allowed",
    })
    approvals.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    built, _findings, _r = scope_build.build(str(approvals), str(records))
    out = built["programs"][0]
    assert "rate_limit_rps" not in out, "none published must not acquire a number in the authority"
    assert out["rate_limit_basis"] == "none_published"
    assert out["rate_limit_as_of"] == "2026-12-17"
    assert "DDoS" in out["rate_limit_quote"]
    assert out["automation"] == "allowed"


@needs_data
def test_a_rate_basis_is_always_one_of_the_three_states():
    """Shape, not coverage. Every basis present must be one of the three, and a none_published claim must carry
    the words and the date it was read from. Whether every live programme has been classified yet is a separate
    question, and one the guard answers safely: a record with no basis is read as unread and refused."""
    doc = load()
    for prog in doc["programs"]:
        if not prog.get("live"):
            continue
        basis = prog.get("rate_limit_basis")
        if basis is not None:
            assert basis in ("published", "none_published", "silent", "unread"), (prog["id"], basis)
        if basis == "none_published":
            assert prog.get("rate_limit_quote") and prog.get("rate_limit_as_of"), (
                "%s: none published needs the words and the date" % prog["id"])
        if basis == "silent":
            assert prog.get("rate_limit_terms_searched") and prog.get("rate_limit_as_of"), (
                "%s: silent needs the terms searched and the date" % prog["id"])
        if basis == "published":
            assert prog.get("rate_limit_rps") is not None, prog["id"]
        assert prog.get("automation") in ("manual_only", "allowed", "unknown", None), (
            prog["id"], prog.get("automation"))


@needs_data
def test_the_seven_refused_programmes_now_state_their_basis():
    """The pass of 2026-12-17 read these seven pages. Two forbid automation, three publish no number, two were
    not readable - and each of those is a different state, which is why one field could not hold them all."""
    doc = load()
    by_id = {p["id"]: p for p in doc["programs"]}
    expect = {
        "paypal": ("manual_only", "none_published"),
        "slack": ("manual_only", "none_published"),
        "github": ("allowed", "none_published"),
        "classdojo": ("allowed", "none_published"),
        "perlego": ("allowed", "none_published"),
        "coinbase": ("unknown", "unread"),
        # the aggregate bbci-measurement was split into its six members on 2026-12-17, each read on its own page
        "superdrug": ("allowed", "published"),
        "capital": ("allowed", "published"),
        "ably": ("allowed", "none_published"),
        "aiven": ("allowed", "none_published"),
        "cloudinary": ("manual_only", "none_published"),
        "shopify": ("unknown", "silent"),
    }
    for pid, (automation, basis) in expect.items():
        prog = by_id[pid]
        assert prog.get("automation") == automation, (pid, prog.get("automation"))
        assert prog.get("rate_limit_basis") == basis, (pid, prog.get("rate_limit_basis"))


@needs_data
def test_build_reports_a_pattern_the_record_stops_naming(tmp_path):
    approvals, records = _fixture(tmp_path, "other.example")
    doc, findings, _ = scope_build.build(str(approvals), str(records))
    assert findings, "a pattern the record does not name must be a finding, not a silence"
    assert "demo.example" in findings[0]
    assert doc["programs"][0]["not_enabled_from_record"] == ["other.example"]


@needs_data
def test_a_record_that_names_no_host_is_marked_unverifiable(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    (records / "demo" / "scope.json").write_text(
        '{"slug": "demo", "in_scope_hosts": [], "assets": [{"covers": "the whole product"}]}',
        encoding="utf-8")
    doc, _findings, _ = scope_build.build(str(approvals), str(records))
    assert doc["programs"][0]["verification"] == "unverifiable_from_record"


@needs_data
def test_build_is_deterministic(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    a, _f1, _r1 = scope_build.build(str(approvals), str(records))
    b, _f2, _r2 = scope_build.build(str(approvals), str(records))
    assert a == b


def _lanes():
    import check_lanes
    return check_lanes, check_lanes.load()


@needs_data
def test_the_ruling_narrowed_the_patterns_no_record_names():
    """Owner ruling, relayed 2026-12-11: narrow to the record."""
    c, (allow, deny) = _lanes()
    for pattern in ("*.aiven.io", "*.cloudinary.com", "capital.com", "swisscom.ch", "bluewin.ch"):
        assert pattern not in allow, "%s should have been narrowed off" % pattern
    # A host is not a pattern. Since the owner's ruling of 2026-12-15 a wildcard names its own apex, so
    # capital.com the host passes through the enabled *.capital.com even though the bare pattern is gone.
    assert c.matches("capital.com", "*.capital.com")
    assert c.allowed("capital.com", allow, deny)
    assert not c.allowed("swisscom.ch", allow, deny), "nothing enables swisscom.ch, apex or wildcard"
    # the record's own named hosts are untouched by a narrowing that only removes patterns
    assert c.allowed("aiven.io", allow, deny)


@needs_data
def test_perlego_apexes_stay_enabled_by_the_ruling():
    c, (allow, deny) = _lanes()
    assert c.allowed("perlego.com", allow, deny)
    assert c.allowed("perlego.ai", allow, deny)
    doc = load()
    perlego = next(p for p in doc["programs"] if p["id"] == "perlego")
    assert {e["pattern"] for e in perlego["exceptions"]} == {"perlego.com", "perlego.ai"}
    assert all(e["owner_decision"] == "accepted" for e in perlego["exceptions"])


@needs_data
def test_shopify_is_off_and_its_exclusions_still_deny():
    """shopify-h1 approved: false on 2026-12-11; its deny list moved to the entry that still names shopify."""
    c, (allow, deny) = _lanes()
    doc = load()
    shop = next(p for p in doc["programs"] if p["id"] == "shopify-h1")
    assert shop["approved"] is False and shop["in_scope"] == []
    assert not c.allowed("community.shopify.com", allow, deny)
    assert not c.allowed("cdn.shopify.com", allow, deny)


@needs_data
def test_nothing_is_enabled_without_a_written_reason():
    doc = load()
    for prog in doc["programs"]:
        if not prog.get("approved") or not prog.get("in_scope"):
            continue
        record_hosts = prog.get("record_hosts") or []
        accepted = {e["pattern"] for e in prog.get("exceptions") or [] if e.get("owner_decision") == "accepted"}
        if not record_hosts:
            continue
        for entry in prog["in_scope"]:
            assert entry["pattern"] in accepted or scope_build.named_by(entry["pattern"], record_hosts), (
                "%s: %s is enabled with no record and no accepted exception" % (prog["id"], entry["pattern"]))


@needs_data
def test_handoff_row_is_counts_only(tmp_path):
    """One row per run: how much, never what."""
    import json as _json
    import handoff_index

    h = tmp_path / "agent-handoff" / "demo.example"
    h.mkdir(parents=True)
    (h / "run_meta.json").write_text(_json.dumps({"run_id": "20261211T1200Z", "phases": {"recon": "OK", "hunt": "PARTIAL"}}))
    (h / "assets.jsonl").write_text('{"host": "a.demo.example"}\n{"host": "b.demo.example"}\n')
    (h / "leads.jsonl").write_text('{"title": "a lead"}\n')
    (h / "evidence.json").write_text(_json.dumps([{"id": 1}, {"id": 2}, {"id": 3}]))

    row = handoff_index.summarise(str(h), "demo.example", "https://example.invalid/runs/1")
    assert row["run"] == "20261211T1200Z"
    assert (row["assets"], row["leads"], row["evidence"], row["phases"]) == (2, 1, 3, 2)
    flat = _json.dumps(row)
    assert "a.demo.example" not in flat and "a lead" not in flat, "the row must not carry target data"
    assert set(row) == set(handoff_index.ROW_FIELDS)


@needs_data
def test_handoff_row_appends_to_a_tracked_index(tmp_path):
    import json as _json
    import handoff_index

    h = tmp_path / "h"
    h.mkdir()
    (h / "assets.jsonl").write_text('{"host": "x"}\n')
    row = handoff_index.summarise(str(h), "demo.example", "")
    jsonl, md = handoff_index.append_to_repo(row, str(tmp_path))
    assert (tmp_path / "runs" / "handoff-index.jsonl").is_file()
    assert "| demo.example |" in (tmp_path / "runs" / "HANDOFF-INDEX.md").read_text()


@needs_data
def test_aiven_named_consoles_are_enabled_and_the_wildcard_is_not():
    """The record names these two; the wildcard was never in it. Restored 2026-12-11."""
    c, (allow, deny) = _lanes()
    assert c.allowed("console.aiven.io", allow, deny)
    assert c.allowed("api.aiven.io", allow, deny)
    assert not c.allowed("*.aiven.io", allow, deny)
    assert not c.allowed("other.aiven.io", allow, deny)


@needs_data
def test_the_authority_carries_no_path_from_the_box_that_built_it():
    doc = load()
    for prog in doc["programs"]:
        for detail in (prog.get("record_detail") or {}).values():
            assert not detail["path"].startswith("/"), "%s: absolute path in the authority" % prog["id"]


# The rebuild may not widen scope as a side effect. 2026-12-15: a rebuild whose stated purpose was one programme
# took okx from 0 enabled patterns to 6 and bitwarden from 0 to 5, and nothing compared the authority before the
# write with the authority after it. These three cases are that defect in both directions.

def _write_authority(path, hosts):
    doc = {"generated": {"by": "test"}, "programs": [
        {"id": "demo", "approved": True, "live": True, "status": "approved",
         "in_scope": [{"pattern": h, "note": ""} for h in hosts]}]}
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


@needs_data
def test_a_rebuild_that_widens_is_refused_and_writes_nothing(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    out = _write_authority(tmp_path / "authoritative_scope.yaml", [])
    before = out.read_text(encoding="utf-8")
    rc = scope_build.main(["--approvals", str(approvals), "--records", str(records),
                           "--records-ref", "test", "--out", str(out)])
    assert rc == 1, "a rebuild that makes a host live for the first time must refuse"
    assert out.read_text(encoding="utf-8") == before, "the refusal must write nothing"


@needs_data
def test_the_same_widening_is_written_when_the_programme_is_named(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    out = _write_authority(tmp_path / "authoritative_scope.yaml", [])
    rc = scope_build.main(["--approvals", str(approvals), "--records", str(records),
                           "--records-ref", "test", "--out", str(out),
                           "--accept-widening", "demo"])
    assert rc == 0, "a named decision is written"
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert [e["pattern"] for e in doc["programs"][0]["in_scope"]] == ["demo.example"]


@needs_data
def test_a_rebuild_that_narrows_is_not_refused(tmp_path):
    approvals, records = _fixture(tmp_path, "demo.example")
    out = _write_authority(tmp_path / "authoritative_scope.yaml", ["demo.example", "gone.example"])
    rc = scope_build.main(["--approvals", str(approvals), "--records", str(records),
                           "--records-ref", "test", "--out", str(out)])
    assert rc == 0, "taking a host out of scope cannot hurt anyone and must not be refused"


# --- the recorded default User-Agent (2026-12-17) ------------------------------------------------------------
# 52 of 56 programmes recorded no User-Agent and the gate refuses to start a run without one, so the build now
# records a default for them. These cases need no checkout: they are the rule, applied to the shapes the live
# authority actually uses.

def test_a_programme_that_names_an_agent_in_a_string_keeps_it():
    own = "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0"
    headers, source = scope_build.effective_headers([own])
    assert source == "programme"
    assert headers == [own], "a programme's own agent must survive byte for byte"
    assert len(headers) == 1, "and it must not gain a second User-Agent beside it"


def test_a_programme_that_names_an_agent_in_a_dict_keeps_it():
    own = {"name": "User-Agent", "value": "BugBounty/42 (YWH)"}
    headers, source = scope_build.effective_headers([own])
    assert source == "programme"
    assert headers == [own]


def test_the_name_match_is_case_insensitive():
    headers, source = scope_build.effective_headers(["user-agent: something"])
    assert source == "programme"
    assert headers == ["user-agent: something"]


def test_a_programme_that_names_none_gets_the_recorded_default():
    headers, source = scope_build.effective_headers([])
    assert source == "default-self-identifying"
    assert headers == ["User-Agent: %s" % scope_build.DEFAULT_UA]
    assert "BugBountyCI/1.0" in scope_build.DEFAULT_UA


def test_other_headers_are_left_alone_and_the_default_is_appended():
    headers, source = scope_build.effective_headers(["X-Intigriti-Username: researcher"])
    assert source == "default-self-identifying"
    assert headers[0] == "X-Intigriti-Username: researcher"
    assert headers[-1].startswith("User-Agent: ")
