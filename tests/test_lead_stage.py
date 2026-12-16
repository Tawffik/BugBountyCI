"""The lead stage: every item it looks at is a lead or a refusal, and the refusal names the reason.

Run 49645843257 produced 304 endpoints and 0 leads. The zero was true and meaningless twice over: the run died
before triage, and the stage never looked at the endpoint inventory at all. A count that does not say what was
looked at cannot be told apart from a quiet target, so these tests plant one of each kind of item and assert where
it lands. A rule that has never refused anything is not known to be on.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TRIAGE = REPO / "scripts" / "run_triage_prioritization.py"
EXPORT = REPO / "scripts" / "export_agent_handoff.py"

SUBZY = "[ VULNERABLE ] -  0-0-cdncrm.developer-sg.example.com  [ Cargo Collective ]"
CORS = "https://api.example.com/x -> ACAO: https://evil.example"


def _rd(tmp_path, *, cors=True, subzy=True, waf=True, sourcemap_lines=0, endpoints=(), live=("api.example.com",),
        hosts=("api.example.com", "0-0-cdncrm.developer-sg.example.com")):
    rd = tmp_path / "results" / "demo"
    for d in ("cors", "targeted", "waf_bypass", "source_maps", "live", "recon"):
        (rd / d).mkdir(parents=True)
    if cors:
        (rd / "cors" / "vulnerable.txt").write_text(CORS + "\n", encoding="utf-8")
    if subzy:
        (rd / "targeted" / "subzy_takeover.txt").write_text(SUBZY + "\n", encoding="utf-8")
    if waf:
        (rd / "waf_bypass" / "waf_fingerprint.txt").write_text("api.example.com  cloudflare\n", encoding="utf-8")
    if sourcemap_lines:
        (rd / "source_maps" / "endpoints.txt").write_text(
            "".join(f"https://api.example.com/v{i}\n" for i in range(sourcemap_lines)), encoding="utf-8")
    if live:
        (rd / "live" / "live.txt").write_text("\n".join(live) + "\n", encoding="utf-8")
    if subzy:
        # A fingerprint is not a takeover: the record, its target and proof of claimability travel with it.
        (rd / "targeted" / "takeover_dns.txt").write_text(
            "0-0-cdncrm.developer-sg.example.com [ 0-0-cdncrm.developer-sg.example.com.s3.example.net ]\n",
            encoding="utf-8")
        (rd / "targeted" / "takeover_claimable.jsonl").write_text(json.dumps({
            "host": "0-0-cdncrm.developer-sg.example.com",
            "reason": "the pointed-at bucket answers with the service's unclaimed-site page",
            "source": "manual claim check", "observed_at": "2026-12-16T00:00:00Z"}) + "\n", encoding="utf-8")
    if hosts:
        (rd / "recon" / "S2-hosts-2026-12-15.tsv").write_text(
            "host\tsource\tscope\n" + "".join(f"{h}\tsubfinder\tin scope\n" for h in hosts), encoding="utf-8")
    if endpoints:
        (rd / "recon" / "S3-endpoints-2026-12-15.tsv").write_text(
            "endpoint\ttakes\treturns\tsource\tbundle_sha256\tbundle_date\n"
            + "".join(f"{u}\t\tnot measured\tkatana\t\t2026-12-15\n" for u in endpoints), encoding="utf-8")
    return rd


def _triage(rd):
    r = subprocess.run([sys.executable, str(TRIAGE), "--results-dir", str(rd)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    triage = rd / "triage"
    leads = [json.loads(l) for l in (triage / "leads.jsonl").read_text().splitlines() if l.strip()]
    refused = [json.loads(l) for l in (triage / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    summary = json.loads((triage / "triage_summary.json").read_text())
    return leads, refused, summary


def _codes(refused):
    out = {}
    for row in refused:
        out[row["reason_code"]] = out.get(row["reason_code"], 0) + 1
    return out


def test_a_lead_carries_its_host_its_artefact_the_line_and_the_sha256(tmp_path):
    rd = _rd(tmp_path)
    leads, _, _ = _triage(rd)
    by_class = {l["class"]: l for l in leads}
    assert set(by_class) == {"Takeover Fingerprint", "CORS Signal"}
    takeover = by_class["Takeover Fingerprint"]
    assert takeover["host"] == "0-0-cdncrm.developer-sg.example.com"
    assert takeover["evidence_path"] == "targeted/takeover_leads.jsonl"
    assert takeover["evidence_line"] == 1
    assert takeover["evidence_sha256"] == hashlib.sha256(
        (rd / "targeted" / "takeover_leads.jsonl").read_bytes()).hexdigest()
    assert takeover["why"] and takeover["next_action"]
    assert takeover["takeover"]["points_at"].startswith("0-0-cdncrm")


def test_an_observation_is_refused_by_name_rather_than_shipped_as_work(tmp_path):
    rd = _rd(tmp_path, cors=False, subzy=False)
    leads, refused, summary = _triage(rd)
    assert leads == []
    assert _codes(refused)["observed_only"] == 1
    assert summary["refused_by_reason"]["observed_only"] == 1


def test_a_line_that_names_no_host_is_refused_by_name(tmp_path):
    rd = _rd(tmp_path, subzy=False)
    (rd / "cors" / "vulnerable.txt").write_text("ACAO reflected for an unknown origin\n", encoding="utf-8")
    leads, refused, _ = _triage(rd)
    assert leads == []
    assert _codes(refused)["no_host"] == 1


def test_a_file_extension_is_not_a_host(tmp_path):
    rd = _rd(tmp_path, subzy=False)
    (rd / "cors" / "vulnerable.txt").write_text("found /db/backup.zip returned 200\n", encoding="utf-8")
    leads, refused, _ = _triage(rd)
    assert leads == []
    assert _codes(refused)["no_host"] == 1


def test_a_cap_is_not_a_silence(tmp_path):
    rd = _rd(tmp_path, cors=False, subzy=False, waf=False, sourcemap_lines=60)
    _, refused, summary = _triage(rd)
    assert summary["capped"] == {"source_maps/endpoints.txt": 10}
    assert _codes(refused)["capped"] == 1
    assert _codes(refused)["observed_only"] == 50


def test_an_endpoint_with_no_signal_is_refused_by_name(tmp_path):
    rd = _rd(tmp_path, endpoints=("https://api.example.com/a", "https://api.example.com/b", "https://api.example.com/c"))
    leads, refused, summary = _triage(rd)
    assert summary["populations"]["endpoints"] == 3
    assert _codes(refused)["no_signal"] == 3
    assert [r["endpoint"] for r in refused if r["reason_code"] == "no_signal"][0].startswith("https://api.example.com/")


def test_the_numbers_add_up_and_agree_with_the_files(tmp_path):
    rd = _rd(tmp_path, endpoints=("https://api.example.com/a",))
    leads, refused, summary = _triage(rd)
    assert summary["considered"] == len(leads) + len(refused)
    assert summary["leads"] == len(leads) and summary["refused"] == len(refused)
    assert sum(summary["refused_by_reason"].values()) == len(refused)
    assert summary["leads"] + summary["validation_required"] == len(leads)


def test_the_page_a_person_reads_names_the_host_and_the_sha(tmp_path):
    rd = _rd(tmp_path)
    leads, _, _ = _triage(rd)
    page = (rd / "triage" / "LEADS.md").read_text()
    for lead in leads:
        assert lead["host"] in page
        assert lead["evidence_sha256"] in page
        assert lead["why"] in page


def _export(rd, tmp_path, scope_text="*.example.com\nexample.com\n"):
    scope = tmp_path / "scope.txt"
    scope.write_text(scope_text, encoding="utf-8")
    out = tmp_path / "handoff"
    r = subprocess.run([sys.executable, str(EXPORT), "--results", str(rd), "--target", "example.com",
                        "--out", str(out), "--program", "demo", "--scope-file", str(scope), "--authorized",
                        "--scope-verdict", "ok"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    leads = [json.loads(l) for l in (out / "leads.jsonl").read_text().splitlines() if l.strip()]
    refused = ([json.loads(l) for l in (out / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
               if (out / "leads-refused.jsonl").exists() else [])
    return leads, refused, json.loads((out / "handoff.json").read_text()), (out / "README.md").read_text()


def test_a_lead_whose_artefact_changed_after_it_was_written_is_refused(tmp_path):
    rd = _rd(tmp_path)
    _triage(rd)
    (rd / "targeted" / "takeover_leads.jsonl").write_text(
        (rd / "targeted" / "takeover_leads.jsonl").read_text() + "\n", encoding="utf-8")
    leads, refused, _, _ = _export(rd, tmp_path)
    assert [l["class"] for l in leads] == ["CORS Signal"]
    assert any(r["code"] == "evidence_changed" for r in refused), refused


def test_a_takeover_on_a_host_that_never_answered_is_admitted(tmp_path):
    """Board decision, 2026-12-16: a takeover lead is admitted on the subdomain inventory, not the live-host list.

    A dangling record answers nothing, and that nothing is what makes it claimable. An asset list built from the
    live hosts made exactly this class unshippable while the takeover stage reported green.
    """
    rd = _rd(tmp_path, cors=False, hosts=("api.example.com", "0-0-cdncrm.developer-sg.example.com"))
    _triage(rd)
    leads, refused, handoff, _ = _export(rd, tmp_path)
    assert [l["host"] for l in leads] == ["0-0-cdncrm.developer-sg.example.com"]
    assert not refused
    asset = {a["host"]: a for a in handoff["assets"]}["0-0-cdncrm.developer-sg.example.com"]
    assert asset["scope_status"] == "in_scope"
    assert asset["x"]["state"] == "discovered"


def test_the_handoff_says_what_the_lead_stage_looked_at(tmp_path):
    rd = _rd(tmp_path, waf=False, endpoints=("https://api.example.com/a",))
    _triage(rd)
    _, _, handoff, readme = _export(rd, tmp_path)
    stage = handoff["run_meta"]["x"]["lead_stage"]
    assert stage["considered"] == 3 and stage["leads"] == 2
    assert "considered by the lead stage: 3" in readme
    assert "no_signal" in readme


def test_the_shape_of_run_49645843257(tmp_path):
    """107 discovered hosts, 64 live, 304 endpoints: the run that produced 0 leads and could not say why.

    Same shape, so the accounting is proven at the size it will meet. The number that matters is not the lead count
    but that every endpoint has an answer: 302 refused for want of a signal, 2 carried by the CORS lines that name
    them, and nothing left over.
    """
    hosts = ["api.example.com"] + [f"h{i}.example.com" for i in range(106)]
    endpoints = [f"https://api.example.com/p{i}" for i in range(302)] + [
        "https://api.example.com/x1", "https://api.example.com/x2"]
    rd = _rd(tmp_path, waf=False, hosts=tuple(hosts), live=tuple(hosts[:64]), endpoints=tuple(endpoints))
    (rd / "cors" / "vulnerable.txt").write_text(
        "https://api.example.com/x1 -> ACAO: https://evil.example\n"
        "https://api.example.com/x2 -> ACAO: https://evil.example\n", encoding="utf-8")
    (rd / "targeted" / "subzy_takeover.txt").write_text(
        SUBZY + "\n[ VULNERABLE ] -  h3.example.com  [ Cargo Collective ]\n", encoding="utf-8")
    leads, refused, summary = _triage(rd)
    assert summary["inventory"]["hosts"] == 107
    assert summary["populations"]["endpoints"] == 304
    # Two CORS leads and one takeover that carries its three facts; the second fingerprint carries none and is
    # refused by name rather than counted as a lead.
    assert summary["leads"] == 3
    assert _codes(refused)["takeover_incomplete"] == 1
    assert _codes(refused)["no_signal"] == 302
    assert summary["considered"] == len(leads) + len(refused)
    assert summary["considered"] == 306


def test_a_host_the_prober_refused_is_not_marked_live(tmp_path):
    """S2-live is one line per probed host with the verdict that decided it.

    Reading its first column alone marked all 100 probed hosts live on run 49645843257, where httpx had answered 64.
    The count is the one number a reader trusts, so it is checked against the file that produced it.
    """
    rd = _rd(tmp_path, hosts=("api.example.com", "dead.example.com"))
    (rd / "recon" / "S2-live-2026-12-15.tsv").write_text(
        "host\tverdict\ttechnique\tstatus\tdetail\n"
        "api.example.com\tlive\thttpx\t200\tapplication/json\n"
        "dead.example.com\trefused\tdnsx\t\tresolved, no HTTP answer\n", encoding="utf-8")
    sys.path.insert(0, str(REPO / "scripts"))
    import inventory
    hosts = inventory.read(rd)["hosts"]
    assert hosts["api.example.com"]["state"] == "live"
    assert hosts["dead.example.com"]["state"] == "discovered"
