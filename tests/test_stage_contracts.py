"""The three stages' seams are contracts, and this is the proof they are enforced rather than described.

Each stage's artefact has a schema in `schemas/` and one checker in `scripts/check_contract.py`. The test does
three things, in the order that matters:

  1. every good fixture passes and every bad fixture is refused, with the refusal naming the field - a checker
     that refused everything would pass a one-sided test, so both directions are pinned;
  2. the chain passes on the fixtures end to end, and breaks at the link that was broken;
  3. every real artefact the two checkouts have on disk is classified by the same checker. This does not assert
     that they pass: a test that went red on debt no push created is a test that gets deleted. It asserts that the
     instrument ran and returned a verdict for each artefact it found, so the real-artefact reading in the report
     cannot quietly become zero artefacts checked.

The fixtures are inert: the host is under the RFC 2606 `.invalid` TLD, which no resolver answers, and the
programme is invented. Nothing here reaches a network, a target or a programme.
"""
import glob
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_contract as cc  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "contracts"


def test_recon_request_good_fixture_passes():
    errs, _ = cc.check_recon_request(str(FIX / "recon-request.good.json"), str(FIX))
    assert errs == [], errs


def test_recon_request_is_refused_on_the_document():
    errs, _ = cc.check_recon_request(str(FIX / "recon-request.bad.json"), str(FIX))
    assert any("$.target" in e for e in errs), errs
    assert any("$.authorisation.read_on" in e for e in errs), errs


def test_recon_request_is_refused_on_the_join_to_its_record():
    """A document can be perfectly shaped and still point at a host the programme's record does not cover."""
    errs, _ = cc.check_recon_request(str(FIX / "recon-request.bad-join.json"), str(FIX))
    assert len(errs) == 1, errs
    assert "in_scope_hosts" in errs[0]


def test_recon_output_good_fixture_passes():
    errs, _ = cc.check_recon_output(str(FIX / "recon-output" / "good"))
    assert errs == [], errs


def test_recon_output_is_refused_when_a_required_path_is_absent_and_a_shape_is_wrong():
    errs, _ = cc.check_recon_output(str(FIX / "recon-output" / "bad"))
    assert any("triage/leads.jsonl" in e for e in errs), errs
    assert any("missing 'score'" in e for e in errs), errs
    assert any("is not a line this producer writes" in e for e in errs), errs


def test_hunt_queue_good_fixture_passes():
    errs, _, rows = cc.check_hunt_queue(str(FIX / "hunt-queue.good.jsonl"))
    assert errs == [], errs
    assert len(rows) == 3


def test_hunt_queue_is_refused_on_a_citationless_row_a_bad_state_and_a_rank_gap():
    errs, _, _ = cc.check_hunt_queue(str(FIX / "hunt-queue.bad.jsonl"))
    assert any("citation" in e for e in errs), errs
    assert any("'probably fine' is not one of" in e for e in errs), errs
    assert any("ranks are not 1..3" in e for e in errs), errs


def test_hunt_plan_good_fixture_passes():
    errs, _ = cc.check_hunt_plan(str(FIX / "hunt-plan.good.json"), str(FIX / "hunt-queue.good.jsonl"))
    assert errs == [], errs


def test_hunt_plan_is_refused_without_a_falsifier_or_a_request():
    errs, _ = cc.check_hunt_plan(str(FIX / "hunt-plan.bad.json"), str(FIX / "hunt-queue.good.jsonl"))
    assert any("falsifier" in e for e in errs), errs
    assert any("$.request.url" in e for e in errs), errs
    assert any("$.request.method" in e for e in errs), errs


class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_the_chain_passes_on_the_fixtures():
    args = _Args(request=str(FIX / "recon-request.good.json"), repo=str(FIX),
                 recon=str(FIX / "recon-output" / "good"), queue=str(FIX / "hunt-queue.good.jsonl"),
                 plan=str(FIX / "hunt-plan.good.json"), class_map=None)
    report, failed = cc.check_chain(args)
    assert failed is None, report


def test_the_chain_breaks_at_the_link_that_was_broken():
    args = _Args(request=str(FIX / "recon-request.bad-join.json"), repo=str(FIX),
                 recon=str(FIX / "recon-output" / "good"), queue=str(FIX / "hunt-queue.good.jsonl"),
                 plan=str(FIX / "hunt-plan.good.json"), class_map=None)
    report, failed = cc.check_chain(args)
    assert failed == "recon-request", report


def test_every_contract_file_parses_and_names_itself():
    for name in cc.CONTRACTS.values():
        doc = json.load(open(ROOT / "schemas" / name, encoding="utf-8"))
        assert doc.get("$id") or doc.get("schema"), name


def test_every_real_artefact_on_disk_gets_a_verdict():
    """The estate's own output, read by the same checker. Classification is asserted; passing is not, because the
    debt these artefacts carry is the finding, not a failure this test should hide or create."""
    bt = os.environ.get("BOUNTY_TARGETS") or str(ROOT.parent / "bounty-targets")
    if not os.path.isdir(bt):
        pytest.skip("no bounty-targets checkout at %s; set BOUNTY_TARGETS to check the recon artefacts" % bt)
    result = cc.check_estate(bt, str(ROOT), str(ROOT / "method" / "class-map.json"))
    checked = sum(len(v) for v in result.values())
    assert checked >= 8, result
    for name, rows in result.items():
        for row in rows:
            assert row[1] is not None, (name, row[0])
