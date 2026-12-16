"""A takeover lead is admitted on the inventory and evidenced by three facts, not by a status code.

The owner ruled on 2026-12-16 that a takeover lead is admitted on the subdomain inventory rather than the live-host
list, because a takeover is the one class where the absence of an answer is the finding: a record that dangles at a
service nobody has claimed answers nothing, and that nothing is what makes it claimable. A handoff that admits a lead
only when its host is live discards every takeover and then reports a takeover stage as green.

The evidence changes with the admission rule. There is no HTTP response to attach, so a takeover lead carries the DNS
record, what that record points at, and proof the target is claimable. A CNAME to a dead service is a fingerprint; it
is a takeover only when the target can be shown claimable.

These tests plant both cases, because a rule that has never been shown to fire is not known to be on - and because
the failure this replaces was a silent zero, which no run could tell apart from a quiet target.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TRIAGE = REPO / "scripts" / "run_triage_prioritization.py"
EXPORT = REPO / "scripts" / "export_agent_handoff.py"

HOST = "0-0-cdncrm.developer-sg.example.com"
DEAD = "dead-cname.example.com"
SUBZY = f"[ VULNERABLE ] -  {HOST}  [ Cargo Collective ]"
SUBZY_DEAD = f"[ VULNERABLE ] -  {DEAD}  [ GitHub Pages ]"
CORS = "https://api.example.com/x -> ACAO: https://evil.example"


def _run(*args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True)


def _results(tmp_path, *, dns=True, claim=True, live=("api.example.com",)):
    rd = tmp_path / "results" / "demo"
    for d in ("targeted", "cors", "live", "subdomains"):
        (rd / d).mkdir(parents=True)
    (rd / "targeted" / "subzy_takeover.txt").write_text(SUBZY + "\n" + SUBZY_DEAD + "\n", encoding="utf-8")
    (rd / "cors" / "vulnerable.txt").write_text(CORS + "\n", encoding="utf-8")
    (rd / "live" / "live.txt").write_text("\n".join(live) + "\n", encoding="utf-8")
    # The inventory holds the takeover hosts; the live list deliberately does not.
    (rd / "subdomains" / "all_subs.txt").write_text(
        "\n".join([HOST, DEAD, "api.example.com"]) + "\n", encoding="utf-8")
    if dns:
        (rd / "targeted" / "takeover_dns.txt").write_text(
            f"{HOST} [ {HOST}.s3.example.net ]\n", encoding="utf-8")
    if claim:
        (rd / "targeted" / "takeover_claimable.jsonl").write_text(json.dumps({
            "host": HOST,
            "reason": "the pointed-at bucket answers with the service's unclaimed-site page",
            "source": "manual claim check, 2026-12-16",
            "observed_at": "2026-12-16T00:00:00Z"}) + "\n", encoding="utf-8")
    return rd


def _triage_rows(rd):
    return [json.loads(l) for l in (rd / "triage" / "leads.jsonl").read_text().splitlines() if l.strip()]


def _triage_refused(rd):
    """The stage's refusal ledger. An incomplete fingerprint is not a lead, so it is here rather than in
    leads.jsonl - a file whose name says lead and whose rows say 'I claim nothing' is how the count got inflated."""
    return [json.loads(l) for l in (rd / "triage" / "leads-refused.jsonl").read_text().splitlines() if l.strip()]


def test_a_fingerprint_alone_is_not_a_takeover_lead(tmp_path):
    rd = _results(tmp_path, dns=False, claim=False)
    assert _run(str(TRIAGE), "--results-dir", str(rd)).returncode == 0
    assert not [r for r in _triage_rows(rd) if r["type"].startswith("Takeover")], "a fingerprint is not a lead"
    takeover = [r for r in _triage_refused(rd) if r["klass"] == "Takeover Fingerprint (incomplete)"]
    assert len(takeover) == 2, takeover
    for row in takeover:
        assert row["reason_code"] == "takeover_incomplete", row
    assert "no DNS record" in takeover[0]["reason"], takeover[0]
    assert "proof the target is claimable" in takeover[0]["reason"], takeover[0]
    refused = [json.loads(l) for l in (rd / "targeted" / "takeover_refused.jsonl").read_text().splitlines() if l.strip()]
    assert {r["host"] for r in refused} == {HOST, DEAD}
    assert all("no DNS record" in r["reason"] for r in refused), refused


def test_a_record_without_a_claimability_proof_is_refused_by_name(tmp_path):
    """The whole point of the third fact: a dangling CNAME is not yet a takeover."""
    rd = _results(tmp_path, claim=False)
    assert _run(str(TRIAGE), "--results-dir", str(rd)).returncode == 0
    refused = [json.loads(l) for l in (rd / "targeted" / "takeover_refused.jsonl").read_text().splitlines() if l.strip()]
    by_host = {r["host"]: r for r in refused}
    assert HOST in by_host, refused
    assert "proof the target is claimable" in by_host[HOST]["reason"], by_host[HOST]
    assert "no DNS record" not in by_host[HOST]["reason"], by_host[HOST]
    assert not [r for r in _triage_rows(rd) if r["status"] == "lead" and r["type"] == "Takeover Fingerprint"]


def test_all_three_facts_make_a_lead_that_ships_on_the_inventory(tmp_path):
    rd = _results(tmp_path)
    assert _run(str(TRIAGE), "--results-dir", str(rd)).returncode == 0
    rows = [r for r in _triage_rows(rd) if r["type"] == "Takeover Fingerprint"]
    assert len(rows) == 1, rows
    assert rows[0]["status"] == "lead"
    assert rows[0]["takeover"]["points_at"] == f"{HOST}.s3.example.net"

    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n", encoding="utf-8")
    out = tmp_path / "handoff"
    r = _run(str(EXPORT), "--results", str(rd), "--target", "example.com", "--out", str(out),
             "--program", "demo", "--scope-file", str(scope), "--authorized", "--scope-verdict", "ok")
    assert r.returncode == 0, r.stdout + r.stderr
    leads = [json.loads(l) for l in (out / "leads.jsonl").read_text().splitlines() if l.strip()]
    by_host = {l["host"]: l for l in leads}
    assert HOST in by_host, r.stdout
    facts = by_host[HOST]["x"]["takeover"]
    assert facts["record"].startswith("CNAME "), facts
    assert facts["points_at"] and facts["claimable"], facts
    # The host is not in the live list, and it is an asset anyway - because the inventory says it exists.
    assets = [json.loads(l) for l in (out / "assets.jsonl").read_text().splitlines() if l.strip()]
    asset = {a["host"]: a for a in assets}[HOST]
    assert asset["x"]["state"] == "discovered", asset
    assert asset["source"].startswith("subdomains/"), asset
    assert asset["scope_status"] == "in_scope", asset
    evidence = json.loads((out / "evidence.json").read_text())
    assert by_host[HOST]["evidence_ref"], by_host[HOST]
    dns = [e for e in evidence if e["id"] in by_host[HOST]["evidence_ref"]]
    assert dns and dns[0]["type"] == "dns", evidence


def test_the_exporter_refuses_a_takeover_lead_that_lost_a_fact(tmp_path):
    """The refusal has to fire on the gate itself, not only in the stage that feeds it."""
    rd = _results(tmp_path)
    (rd / "triage").mkdir()
    lead = {
        "id": "0123456789abcdef", "source": "takeover", "type": "Takeover Fingerprint", "severity": "high",
        "status": "lead", "confidence": "medium", "host": HOST,
        "takeover": {"record": f"CNAME {HOST} -> {HOST}.s3.example.net", "points_at": f"{HOST}.s3.example.net",
                     "claimable": ""},
        "_evidence_path": "targeted/takeover_dns.txt", "evidence_path": "targeted/takeover_dns.txt",
        "evidence": "planted", "dedupe_key": "takeover-1", "never_auto_confirmed": True,
    }
    (rd / "triage" / "leads.jsonl").write_text(json.dumps(lead) + "\n", encoding="utf-8")
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\n", encoding="utf-8")
    out = tmp_path / "handoff"
    r = _run(str(EXPORT), "--results", str(rd), "--target", "example.com", "--out", str(out),
             "--program", "demo", "--scope-file", str(scope), "--authorized", "--scope-verdict", "ok")
    assert r.returncode == 0, r.stdout + r.stderr
    leads = [json.loads(l) for l in (out / "leads.jsonl").read_text().splitlines() if l.strip()]
    assert leads == [], leads
    refused = [json.loads(l) for l in (out / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    assert refused and "proof the target is claimable" in refused[0]["reason"], refused


def test_a_lead_on_a_host_that_is_nowhere_is_still_refused(tmp_path):
    """The inventory widens admission for takeovers only; every other class still needs an asset of the run."""
    rd = _results(tmp_path)
    (rd / "triage").mkdir()
    lead = {"id": "fedcba9876543210", "source": "cors", "type": "CORS Signal", "severity": "medium",
            "status": "lead", "confidence": "medium", "host": "elsewhere.example.net",
            "_evidence_path": "cors/vulnerable.txt", "evidence_path": "cors/vulnerable.txt",
            "evidence": "planted", "dedupe_key": "cors-1", "never_auto_confirmed": True}
    (rd / "triage" / "leads.jsonl").write_text(json.dumps(lead) + "\n", encoding="utf-8")
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\n*.example.net\n", encoding="utf-8")
    out = tmp_path / "handoff"
    r = _run(str(EXPORT), "--results", str(rd), "--target", "example.com", "--out", str(out),
             "--program", "demo", "--scope-file", str(scope), "--authorized", "--scope-verdict", "ok")
    assert r.returncode == 0, r.stdout + r.stderr
    refused = [json.loads(l) for l in (out / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    assert refused and refused[0]["reason"] == "host is not an asset of this run: elsewhere.example.net", refused
