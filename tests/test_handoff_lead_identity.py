"""A lead the hunt cannot reproduce must not leave the producer.

Run 49587074035's handoff carried 296 leads and not one of them named a host: `export_agent_handoff.py` popped the
`host` field off any lead whose host was not in the in-scope asset set and kept the lead. A "Takeover Fingerprint" at
high/medium that names no host cannot be worked, and the next stage's first move is to rediscover which asset it meant.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "export_agent_handoff.py"
sys.path.insert(0, str(REPO / "scripts"))


def _run(tmp_path, leads):
    results = tmp_path / "results" / "123-example.com"
    (results / "extracted" / "triage").mkdir(parents=True)
    (results / "live").mkdir()
    art = results / "meta" / "proof.txt"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text("GET /x -> 200\n", encoding="utf-8")
    rows = []
    for lead in leads:
        # Not a takeover class: since 2026-12-16 a takeover lead also has to carry the DNS record, its target and a
        # claimability proof (tests/test_takeover_leads.py). These cases are about host identity, not that rule.
        row = {"severity": "high", "confidence": "medium", "source": "cors",
               "status": "new", "class": "CORS Signal"}
        row.update(lead)
        rows.append(json.dumps(row))
    (results / "extracted" / "triage" / "leads.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (results / "live" / "hostname_targets.txt").write_text("example.com\napi.example.com\n", encoding="utf-8")
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n", encoding="utf-8")
    out = tmp_path / "handoff"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--target", "example.com", "--out", str(out),
                           "--scope-file", str(scope), "--scope-verdict", "ok"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    handoff = json.loads((out / "handoff.json").read_text())
    refused = []
    if (out / "leads-refused.jsonl").exists():
        refused = [json.loads(l) for l in (out / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    return handoff, refused


def test_a_lead_with_its_host_in_scope_survives_with_its_host(tmp_path):
    handoff, _ = _run(tmp_path, [{"id": "a", "dedupe_key": "d-a", "host": "example.com",
                                  "evidence": "meta/proof.txt"}])
    assert [l["host"] for l in handoff["leads"]] == ["example.com"]


def test_a_lead_whose_host_is_out_of_scope_is_refused_not_stripped(tmp_path):
    # The defect: this lead kept its place in the handoff and lost the only field that named it.
    handoff, refused = _run(tmp_path, [{"id": "b", "dedupe_key": "d-b", "host": "outside.example.org",
                                        "evidence": "meta/proof.txt"}])
    assert handoff["leads"] == [], "an out-of-scope lead must not be emitted"
    assert refused and "out of scope" in refused[0]["reason"]


def test_a_lead_that_names_no_host_is_refused(tmp_path):
    handoff, refused = _run(tmp_path, [{"id": "c", "dedupe_key": "d-c", "evidence": "meta/proof.txt"}])
    assert handoff["leads"] == []
    assert refused and "no host" in refused[0]["reason"]


def test_a_lead_with_nothing_to_check_it_against_is_refused(tmp_path):
    # 2026-12-15: all 296 leads went out with evidence_ref [] and evidence.json [], so nothing could be reproduced.
    handoff, refused = _run(tmp_path, [{"id": "d", "dedupe_key": "d-d", "host": "example.com"}])
    assert handoff["leads"] == []
    assert refused and "no evidence" in refused[0]["reason"]


def test_the_refused_count_carries_its_reason(tmp_path):
    # 296 leads refused and 0 kept is the true count of what was reproducible. The number must travel with why, in the
    # README the consumer reads and on stdout, or the next reader concludes the pipeline broke.
    handoff, refused = _run(tmp_path, [{"id": "e", "dedupe_key": "d-e"},
                                       {"id": "f", "dedupe_key": "d-f", "host": "outside.example.org",
                                        "evidence": "meta/proof.txt"}])
    assert handoff["leads"] == []
    import export_agent_handoff as ex
    sentence = ex.refusal_summary(refused)
    assert sentence.startswith("2 lead(s) refused:")
    assert "named no host" in sentence and "outside the scope" in sentence
    assert "carried no evidence" in sentence, sentence
    readme = (tmp_path / "handoff" / "README.md").read_text()
    assert sentence in readme, readme
