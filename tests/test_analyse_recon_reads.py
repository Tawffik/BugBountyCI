"""Three readers in analyse_recon that opened something nobody writes, or wrote nothing when they found nothing.

Each case here is planted from a real measurement on 2026-12-16, and each one fails against the reader as it was:

  the [LEAD] tag        the preview carries four tags, the reader matched three; 108 entries were dropped across the
                        four runs that otherwise pass (doctolib 19, ably 35, aiven 53, cloudinary 1), with no note
  cloudfail             the reader extracts `Real IP Address of <host>: <ip>`; cloudfail writes its log of fetching
                        Cloudflare's ranges, so the branch produced 0 rows on all four runs that have the file, silently
  01b-inventory.json    the producer writes `<results>/graphql/01b-inventory.json` and the harness writes
                        `<run>/01b-inventory.json`; the reader opened the root only, and the file is absent from all 8
                        real recon directories

Nothing here reaches a network, a target or a programme: every input is written by the test into a temporary
directory and the host is under the reserved `.invalid` TLD.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import analyse_recon  # noqa: E402


def build(root, inventory=True, cloudfail=True):
    root.mkdir(parents=True, exist_ok=True)
    (root / "detection").mkdir(exist_ok=True)
    (root / "detection" / "hunter_queue_preview.txt").write_text(
        "# Access-Control Intelligence - preview shortlist (V1)\n"
        "\n"
        "[HIGH_SIGNAL] https://www.fixture.invalid/admin/users\n"
        "  original: https://www.fixture.invalid/admin/users\n"
        "  reason: status 200 != blocked-baseline 403\n"
        "\n"
        "[LEAD] https://www.fixture.invalid/reports\n"
        "  original: https://www.fixture.invalid/reports\n"
        "  reason: remains LEAD (need structured/sensitive content for HIGH_SIGNAL)\n")
    (root / "live").mkdir(exist_ok=True)
    (root / "live" / "hostname_targets.txt").write_text("https://www.fixture.invalid/\n")
    (root / "cloud").mkdir(exist_ok=True)
    (root / "cloud" / "cloakquest.txt").write_text(
        "Visible IP Address: 192.0.2.10\n"
        "[+] Real IP Address of www.fixture.invalid: 192.0.2.11\n")
    if cloudfail:
        (root / "cloud" / "cloudfail.txt").write_text(
            "[10:00:00] Fetching Cloudflare IP ranges...\n"
            "[10:00:01] Loaded 15 CIDR ranges\n"
            "[10:00:02] Done. No origin candidates in this pass.\n")
    if inventory:
        (root / "graphql").mkdir(exist_ok=True)
        (root / "graphql" / "01b-inventory.json").write_text(json.dumps({
            "stage": "01b", "host": "www.fixture.invalid", "base": "https://www.fixture.invalid",
            "read_on": "2026-01-01", "source": "fixture", "input": ["/app.js"], "spec": {},
            "rows": [
                {"method": "POST", "path": "/graphql", "params": ["id"], "path_params": [],
                 "params_source": "bundle", "found_in": "/app.js", "confirmed": True, "last_test": None,
                 "graphql_operation": {"name": "getThing", "kind": "query",
                                       "document": "query getThing($id: ID!) { thing(id: $id) { id name } }",
                                       "required": ["id"]}},
                {"method": "POST", "path": "/graphql", "params": ["id"], "path_params": [],
                 "params_source": "bundle", "found_in": "/app.js", "confirmed": True, "last_test": None,
                 "graphql_operation": {"name": "setThing", "kind": "mutation",
                                       "document": "mutation setThing($id: ID!) { thing(id: $id) { id } }",
                                       "required": ["id"]}},
            ]}, indent=2) + "\n")


def test_the_lead_tag_is_carried_and_ranked_below_medium(tmp_path):
    build(tmp_path)
    rows, _ = analyse_recon.analyse(str(tmp_path), "fixture.invalid")
    lead = [r for r in rows if r["what"].startswith("LEAD in the access-control preview")]
    assert len(lead) == 1, [r["what"] for r in rows]
    assert lead[0]["score"] == 45
    assert lead[0]["state"] == "actionable"
    assert "kept it a LEAD" in lead[0]["why"]
    assert lead[0]["citation"].endswith("hunter_queue_preview.txt:7")


def test_high_signal_still_outranks_lead(tmp_path):
    build(tmp_path)
    rows, _ = analyse_recon.analyse(str(tmp_path), "fixture.invalid")
    high = [r for r in rows if r["what"].startswith("HIGH_SIGNAL")]
    lead = [r for r in rows if r["what"].startswith("LEAD")]
    assert high and lead
    assert high[0]["score"] > lead[0]["score"]


def test_a_cloudfail_file_that_yields_nothing_is_a_hole_and_not_a_zero(tmp_path):
    build(tmp_path)
    rows, notes = analyse_recon.analyse(str(tmp_path), "fixture.invalid")
    holes = [r for r in rows if r["asset"] == "cloudfail (whole instrument)"]
    assert len(holes) == 1, [r["asset"] for r in rows]
    assert holes[0]["state"] == "NOT MEASURED"
    assert holes[0]["score"] == 0
    assert any("cloudfail" in n and "NOT MEASURED" in n for n in notes), notes
    # and the instrument whose output does match the reader still produces its row
    assert [r for r in rows if r["asset"] == "www.fixture.invalid" and r["kind"] == "origin"]


def test_the_graphql_inventory_is_read_from_the_subdirectory_the_producer_writes(tmp_path):
    build(tmp_path)
    rows, notes = analyse_recon.analyse(str(tmp_path), "fixture.invalid")
    ops = [r for r in rows if isinstance(r.get("graphql_operation"), dict)]
    assert len(ops) == 2, [r["what"] for r in rows]
    query = [r for r in ops if r["graphql_operation"]["name"] == "getThing"][0]
    assert query["state"] == "actionable"
    assert query["graphql_operation"]["document"].startswith("query getThing")
    mutation = [r for r in ops if r["graphql_operation"]["name"] == "setThing"][0]
    assert mutation["state"] == "NOT MEASURED"
    assert any("GraphQL" in n and "operation row" in n for n in notes), notes


def test_a_missing_inventory_is_recorded_as_a_hole(tmp_path):
    build(tmp_path, inventory=False)
    rows, notes = analyse_recon.analyse(str(tmp_path), "fixture.invalid")
    assert not [r for r in rows if r.get("graphql_operation")]
    assert any("no 01b-inventory.json" in n for n in notes), notes
