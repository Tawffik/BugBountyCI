"""A lead has to survive the trip from the stage that found it to the handoff a lane reads.

On 2026-12-15 the exporter refused all 296 leads of a real run with "none named a host and none carried evidence",
and the same night a Doctolib run produced 304 endpoints and 0 leads because it stopped before triage ever ran.
Both look identical from the outside: a zero. These tests make the difference visible, and they pin the chain that
makes a lead shippable:

  triage reads a tool's line  ->  the row names the host and the artefact it came from  ->  the exporter hashes
  that artefact into an evidence row  ->  the lead ships with a reference a hunt can reproduce.

A planted case, because a rule that has never been shown to fire is not known to be on.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TRIAGE = REPO / "scripts" / "run_triage_prioritization.py"
EXPORT = REPO / "scripts" / "export_agent_handoff.py"

SUBZY = "[ VULNERABLE ] -  0-0-cdncrm.developer-sg.example.com  [ Cargo Collective ]"
# A fingerprint with nothing behind it. Since 2026-12-16 this is not a lead: a takeover lead carries the record, what
# it points at, and proof the target is claimable, and this line carries none of the three (tests/test_takeover_leads.py).
SUBZY_BARE = "[ VULNERABLE ] -  bare-fingerprint.example.com  [ GitHub Pages ]"
CORS = "https://api.example.com/x -> ACAO: https://evil.example"


def _results(tmp_path, live_lines=("0-0-cdncrm.developer-sg.example.com", "api.example.com")):
    rd = tmp_path / "results" / "demo"
    (rd / "targeted").mkdir(parents=True)
    (rd / "cors").mkdir(parents=True)
    (rd / "live").mkdir(parents=True)
    (rd / "targeted" / "subzy_takeover.txt").write_text(SUBZY + "\n" + SUBZY_BARE + "\n", encoding="utf-8")
    (rd / "targeted" / "takeover_dns.txt").write_text(
        "0-0-cdncrm.developer-sg.example.com [ 0-0-cdncrm.s3.example.net ]\n", encoding="utf-8")
    (rd / "targeted" / "takeover_claimable.jsonl").write_text(json.dumps({
        "host": "0-0-cdncrm.developer-sg.example.com",
        "reason": "the pointed-at bucket answers with the service's unclaimed-site page",
        "source": "manual claim check", "observed_at": "2026-12-16T00:00:00Z"}) + "\n", encoding="utf-8")
    (rd / "cors" / "vulnerable.txt").write_text(CORS + "\n", encoding="utf-8")
    (rd / "live" / "live.txt").write_text("\n".join(live_lines) + "\n", encoding="utf-8")
    return rd


def _run(*args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True)


def test_a_planted_endpoint_produces_a_lead_that_names_its_host_and_its_artefact(tmp_path):
    rd = _results(tmp_path)
    r = _run(str(TRIAGE), "--results-dir", str(rd))
    assert r.returncode == 0, r.stdout + r.stderr
    rows = [json.loads(l) for l in (rd / "triage" / "leads.jsonl").read_text().splitlines() if l.strip()]
    assert len(rows) == 2, rows
    by_type = {row["type"]: row for row in rows}
    assert by_type["Takeover Fingerprint"]["host"] == "0-0-cdncrm.developer-sg.example.com"
    # The artefact is the row that carries all three facts, not the DNS capture alone: hashing only the record
    # would leave the claimability proof unhashed, and a reader could not tell whether it changed.
    assert by_type["Takeover Fingerprint"]["_evidence_path"] == "targeted/takeover_leads.jsonl"
    assert by_type["Takeover Fingerprint"]["takeover"]["claimable"], by_type["Takeover Fingerprint"]
    assert by_type["CORS Signal"]["host"] == "api.example.com"
    assert by_type["CORS Signal"]["_evidence_path"] == "cors/vulnerable.txt"
    # The bare fingerprint is kept, and kept out of the leads, with the fact it is missing written on it. It is in
    # the refusal ledger rather than in a file whose name says lead: a row that claims nothing is not a lead.
    refused = [json.loads(l) for l in (rd / "triage" / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    incomplete = [r for r in refused if r.get("klass") == "Takeover Fingerprint (incomplete)"]
    assert len(incomplete) == 1, refused
    assert incomplete[0]["reason_code"] == "takeover_incomplete"
    assert "no proof the target is claimable" in incomplete[0]["reason"]


def test_the_lead_ships_with_an_evidence_row_hashed_from_the_artefact(tmp_path):
    rd = _results(tmp_path)
    assert _run(str(TRIAGE), "--results-dir", str(rd)).returncode == 0
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n", encoding="utf-8")
    out = tmp_path / "handoff"
    r = _run(str(EXPORT), "--results", str(rd), "--target", "example.com", "--out", str(out),
             "--program", "demo", "--scope-file", str(scope), "--authorized", "--scope-verdict", "ok")
    assert r.returncode == 0, r.stdout + r.stderr
    leads = [json.loads(l) for l in (out / "leads.jsonl").read_text().splitlines() if l.strip()]
    assert len(leads) == 2, r.stdout
    for lead in leads:
        assert lead["host"], lead
        assert lead["evidence_ref"], lead
    evidence = json.loads((out / "evidence.json").read_text())
    assert {e["ref"] for e in evidence} == {"targeted/takeover_leads.jsonl", "cors/vulnerable.txt"}
    assert all(len(e["sha256"]) == 64 for e in evidence)
    assert "refused" not in r.stdout or "refused=0" in r.stdout, r.stdout


def test_a_lead_whose_host_is_not_an_asset_is_refused_by_name(tmp_path):
    """The gate has to refuse something, or it is not known to be on."""
    # The fixture needs an in-scope resolved host AND a written scope, or the inventory-level gate
    # refuses before the per-lead path this test is about is reached. The lead still names a host
    # the inventory does not hold, which is the refusal being pinned.
    rd = _results(tmp_path, live_lines=("someone-else.example", "www.example.com"))
    assert _run(str(TRIAGE), "--results-dir", str(rd)).returncode == 0
    out = tmp_path / "handoff"
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n", encoding="utf-8")
    r = _run(str(EXPORT), "--results", str(rd), "--target", "example.com", "--out", str(out),
             "--program", "demo", "--scope-file", str(scope), "--authorized", "--scope-verdict", "ok")
    assert "refused" in r.stdout, r.stdout
    assert "leads=0" in r.stdout, r.stdout
