"""Each primitive has to fire on the vulnerable twin, stay silent on the hardened one, and say why it stayed silent.

A probe that fires on both measures itself; a probe that fires on neither measures nothing; and a hardened twin that
answers 404 because the server is broken is not a falsified finding. All three failure modes are checked, and the
discrimination check is itself tested with a rig that lies.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts" / "primitives"))

import kit  # noqa: E402
import run_rigs  # noqa: E402


def _result():
    return kit.run_all()


def test_all_three_rigs_discriminate():
    r = _result()
    assert r["rigs_total"] == 3 and r["discriminating"] == 3, [(x["primitive"], x["discriminates"]) for x in r["rigs"]]


def test_the_hardened_twins_refuse_for_the_reason_the_primitive_is_about():
    r = {x["primitive"]: x for x in _result()["rigs"]}
    ident = r["second_identity"]["rows"]
    assert ident["vulnerable"]["cross_account"]["response"]["status"] == 200
    assert '"owner": "bob"' in ident["vulnerable"]["cross_account"]["response"]["body"]
    assert ident["hardened"]["cross_account"]["response"]["status"] == 403
    # the hardened server still works: alice reads her own invoice, and no session is still 401
    assert ident["hardened"]["own_object"]["response"]["status"] == 200
    assert ident["hardened"]["no_session"]["response"]["status"] == 401

    up = r["multipart_sender"]["rows"]
    assert up["vulnerable"]["fetch_back"]["response"]["status"] == 200
    assert "svg" in up["vulnerable"]["fetch_back"]["response"]["content_type"].lower()
    assert kit.MARKER in up["vulnerable"]["fetch_back"]["response"]["body"]
    assert up["hardened"]["upload"]["response"]["status"] == 415
    assert up["hardened"]["fetch_back"]["response"]["status"] == 404

    conc = r["concurrent_sender"]["rows"]
    # What the primitive is: one slot can be claimed more than once when the claims race. How many of the eight win
    # is a fact about the scheduler, not about the bug - asserting all eight made this test fail on a loaded CI
    # runner (run 50036970843: 7 accepted of 8 sent), which is the rig measuring the machine.
    assert conc["vulnerable"]["accepted"] > 1, conc["vulnerable"]
    assert conc["vulnerable"]["errors"] == 0, conc["vulnerable"]
    assert conc["hardened"]["errors"] == 0, conc["hardened"]
    assert conc["hardened"]["accepted"] == 1
    assert sorted(x["response"]["status"] for x in conc["hardened"]["responses"]).count(409) == conc["hardened"]["sent"] - 1


def test_the_discrimination_check_fires_on_a_rig_that_only_ever_fires():
    lies = {"rigs": [{"primitive": "fake", "rows": {"vulnerable": {"fires": True}, "hardened": {"fires": True}},
                      "discriminates": False, "hardened_refusal": "answered 200"}]}
    ok, problems = run_rigs.evaluate(lies)
    assert not ok and "measures the probe" in problems[0], problems

    silent = {"rigs": [{"primitive": "fake", "rows": {"vulnerable": {"fires": False}, "hardened": {"fires": False}},
                        "discriminates": False, "hardened_refusal": "answered 404"}]}
    ok, problems = run_rigs.evaluate(silent)
    assert not ok and "measures nothing" in problems[0], problems

    broken = {"rigs": [{"primitive": "fake", "rows": {"vulnerable": {"fires": True}, "hardened": {"fires": False}},
                        "discriminates": True, "hardened_refusal": ""}]}
    ok, problems = run_rigs.evaluate(broken)
    assert not ok and "without saying how" in problems[0], problems
