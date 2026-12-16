"""The hunt's memory: asked before it plans, written after, and refusing a surface that already has a verdict.

The owner's words are that when we find something it comes back a duplicate. This pins the three answers the memory
can give - clean, unmeasured, duplicate - and the wiring: `hunt_plan.py` refuses a plan whose surface and class
already reached a verdict, and records its own attempt when it plans one.

The verdict is the fourth field and the hunt does not write it. That is the point of
`test_a_recorded_attempt_without_a_verdict_is_unmeasured_not_clean`: an attempt nothing recorded an outcome for is
re-tryable, never reported as clean.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import attempt_memory as am  # noqa: E402

URL = "https://h.example/api/fetch?u=http://169.254.169.254/"
CLASS = "ssrf"
PLAN = {"schema": "bounty-targets.hunt-plan.v1",
        "class": {"id": CLASS, "card_source": "card-7"},
        "request": {"method": "GET", "url": URL},
        "falsifier": "the server makes no outbound request and no metadata body comes back"}


def _class_map(tmp_path):
    p = tmp_path / "map.json"
    p.write_text(json.dumps({"schema": "bounty-targets.class-map.v1", "classes": [{
        "id": CLASS, "name": "server-side request forgery", "queue_class": "ssrf",
        "request": {"method": "GET", "url_template": "{url}"},
        "falsifier": PLAN["falsifier"], "evidence_required": ["the outbound request"],
        "source": {"kind": "disclosed-report", "report": "card-7", "paid": True}}]}))
    return p


def _queue(tmp_path):
    p = tmp_path / "queue.jsonl"
    p.write_text(json.dumps({"rank": 1, "asset": URL, "class": "ssrf", "state": "actionable",
                             "citation": "recon/urls.txt:12", "what": "ssrf on a fetch parameter"}) + "\n")
    return p


def test_an_unrecorded_surface_is_clean(tmp_path):
    ans = am.ask(am.load(str(tmp_path / "store.jsonl")), URL, CLASS)
    assert ans["state"] == "clean" and ans["record"] is None


def test_a_recorded_attempt_without_a_verdict_is_unmeasured_not_clean(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    ans = am.ask(am.load(store), URL, CLASS)
    assert ans["state"] == "asked-no-proof"
    assert ans["retryable"] is False, "the same plan on the same surface must not be re-walked"
    assert "same plan" in ans["reads"]


def test_a_different_technique_makes_the_same_surface_retryable(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, dict(PLAN, queue_row={"instrument": "query-parameter reflection"}))
    ans = am.ask(am.load(store), URL, CLASS, technique="header reflection", instrument="")
    assert ans["state"] == "asked-no-proof" and ans["retryable"] is True
    assert "technique" in ans["differs"]


def test_a_verdict_makes_the_surface_a_duplicate(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    am.set_verdict(store, URL, CLASS, "negative", "results/123/leads.jsonl")
    ans = am.ask(am.load(store), URL, CLASS)
    assert ans["state"] == "duplicate"
    assert ans["record"]["verdict"] == "negative"
    assert "leads.jsonl" in ans["reads"]


def test_a_different_class_on_the_same_surface_is_not_a_duplicate(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    am.set_verdict(store, URL, CLASS, "positive", "results/123/leads.jsonl")
    assert am.ask(am.load(store), URL, "open redirect")["state"] == "clean"


def test_the_record_carries_the_four_fields(tmp_path):
    store = str(tmp_path / "store.jsonl")
    row = am.record(store, PLAN)
    assert row["host"] == "h.example" and row["path"] == "/api/fetch"
    assert row["class"] == CLASS and row["falsifier"] == PLAN["falsifier"]
    assert row["verdict"] == "unmeasured"


def test_the_hunt_refuses_a_surface_that_already_reached_a_verdict(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    am.set_verdict(store, URL, CLASS, "negative", "results/123/leads.jsonl")
    out = tmp_path / "plan"
    res = subprocess.run([sys.executable, str(ROOT / "scripts" / "hunt_plan.py"), "--queue", str(_queue(tmp_path)),
                          "--class-map", str(_class_map(tmp_path)), "--out", str(out), "--memory", store],
                         capture_output=True, text=True)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "REFUSED" in res.stderr and "duplicate" in res.stderr
    assert not Path(str(out) + ".json").exists(), "a refused plan must not be written"


def test_the_hunt_records_its_own_attempt_when_it_plans_one(tmp_path):
    store = str(tmp_path / "store.jsonl")
    res = subprocess.run([sys.executable, str(ROOT / "scripts" / "hunt_plan.py"), "--queue", str(_queue(tmp_path)),
                          "--class-map", str(_class_map(tmp_path)), "--out", str(tmp_path / "plan"),
                          "--memory", store], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr
    rows = am.load(store)
    assert len(rows) == 1 and rows[0]["class"] == CLASS and rows[0]["verdict"] == "unmeasured"


def test_the_verdict_source_is_the_validation_artifact_with_its_hash(tmp_path):
    import hashlib
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    validation = tmp_path / "historical_validations.jsonl"
    validation.write_text('{"outcome": "CURRENTLY_UNREACHABLE"}\n')
    am.set_verdict(store, URL, CLASS, "negative", str(validation))
    ans = am.ask(am.load(store), URL, CLASS)
    src = ans["record"]["verdict_source"]
    assert src["kind"] == "validation" and src["path"] == str(validation)
    assert src["sha256"] == hashlib.sha256(validation.read_bytes()).hexdigest()
    assert src["sha256"][:12] in ans["reads"]


def test_a_report_that_disagrees_is_an_exception_not_a_new_verdict(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    validation = tmp_path / "historical_validations.jsonl"
    validation.write_text("{}\n")
    am.set_verdict(store, URL, CLASS, "negative", str(validation))
    report = tmp_path / "submission.md"
    report.write_text("# we submitted it as a finding\n")
    am.add_exception(store, URL, CLASS, str(report), "the report argues the path is live")
    ans = am.ask(am.load(store), URL, CLASS)
    assert ans["state"] == "duplicate"
    assert ans["record"]["verdict"] == "negative", "a report must not overwrite the measurement"
    assert len(ans["exceptions"]) == 1
    assert "1 report(s) disagree" in ans["reads"]


def test_a_validation_with_no_plan_still_lands_in_the_store(tmp_path):
    store = str(tmp_path / "store.jsonl")
    validation = tmp_path / "v.jsonl"
    validation.write_text("{}\n")
    row = am.set_verdict(store, URL, CLASS, "positive", str(validation))
    assert row is not None and row["verdict"] == "positive"
    assert am.ask(am.load(store), URL, CLASS)["state"] == "duplicate"


def test_only_two_validation_outcomes_are_verdicts():
    import importlib.util
    spec = importlib.util.spec_from_file_location("vhp", ROOT / "scripts" / "validate_historical_pivots.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.verdict_for("VALIDATED_SUBSTANTIVE") == "positive"
    assert m.verdict_for("CURRENTLY_UNREACHABLE") == "negative"
    for not_a_verdict in ("NOT_RUN", "REDIRECTED", "BLOCKED_OR_RATE_LIMITED", "VALIDATION_ERROR",
                          "CURRENTLY_REACHABLE", ""):
        assert m.verdict_for(not_a_verdict) == "", "%r must leave the surface unmeasured" % not_a_verdict


def test_the_hunt_refuses_the_same_plan_on_the_same_surface(tmp_path):
    store = str(tmp_path / "store.jsonl")
    am.record(store, PLAN)
    out = tmp_path / "plan"
    res = subprocess.run([sys.executable, str(ROOT / "scripts" / "hunt_plan.py"), "--queue", str(_queue(tmp_path)),
                          "--class-map", str(_class_map(tmp_path)), "--out", str(out), "--memory", store],
                         capture_output=True, text=True)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "same plan" in res.stderr
    assert not Path(str(out) + ".json").exists()
