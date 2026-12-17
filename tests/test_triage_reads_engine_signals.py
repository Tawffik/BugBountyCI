"""The engines' 31 leads reached no ledger, and the two classes were not leads anyway.

Run 49923903214: access-control-v1 called 2 items a LEAD by comparing a 400 against a 403 (two rejections), and
ssrf-v1 called 29 a LEAD while its own reason said "unstable across replay - NOT promoted". Neither file was read by
the lead stage. The rule now reads them and decides from the statuses and the replay result, not from the label.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "run_triage_prioritization.py"
sys.path.insert(0, str(REPO / "scripts"))

import run_triage_prioritization as triage  # noqa: E402


def _row(**kw):
    base = {"engine": "access-control-v1", "class": "access control", "url": "https://a.example//..%2f",
            "host": "a.example", "engine_classification": "LEAD", "reason": "", "stable": None,
            "baseline_status": 403, "mutation_status": 400, "scope_status": "in_scope"}
    base.update(kw)
    return json.dumps(base)


def test_two_rejections_are_not_a_bypass():
    klass, sev, bucket = triage._engine_signal(_row(baseline_status=403, mutation_status=400))
    assert (klass, bucket) == ("Access Control Rejection", "observed"), (klass, bucket)


def test_a_bypass_candidate_needs_one_response_that_is_not_a_rejection():
    klass, sev, bucket = triage._engine_signal(_row(baseline_status=403, mutation_status=200))
    assert (klass, bucket) == ("Access Control Bypass Candidate", "validation_required"), (klass, bucket)


def test_a_rate_limited_answer_is_not_an_ssrf_signal():
    # 27 of the 29 ssrf leads on run 49923903214 were a 403 compared against a 429.
    klass, sev, bucket = triage._engine_signal(_row(engine="ssrf-v1", **{"class": "ssrf"}, stable=True,
                                                   baseline_status=429, mutation_status=403))
    assert (klass, bucket) == ("SSRF Rate-Limit Artifact", "observed"), (klass, bucket)


def test_an_unstable_ssrf_differential_is_not_a_lead():
    klass, sev, bucket = triage._engine_signal(_row(engine="ssrf-v1", **{"class": "ssrf"}, stable=False,
                                                   baseline_status=403, mutation_status=200))
    assert (klass, bucket) == ("SSRF Differential Unstable", "observed"), (klass, bucket)
    klass, sev, bucket = triage._engine_signal(_row(engine="ssrf-v1", **{"class": "ssrf"}, stable=True,
                                                   baseline_status=403, mutation_status=200))
    assert (klass, bucket) == ("SSRF Candidate", "validation_required"), (klass, bucket)
    klass, sev, bucket = triage._engine_signal(_row(engine="ssrf-v1", **{"class": "ssrf"}, stable=None,
                                                   baseline_status=403, mutation_status=200))
    assert (klass, bucket) == ("SSRF Differential Unmeasured", "observed"), (klass, bucket)


def test_the_ledger_names_every_engine_row(tmp_path):
    rd = tmp_path / "results" / "run"
    (rd / "detection").mkdir(parents=True)
    (rd / "recon").mkdir(parents=True)
    (rd / "recon" / "S2-live-2026-12-16.tsv").write_text(
        "host\tverdict\ttechnique\tstatus\tdetail\na.example\tlive\thttpx\t200\tok\n", encoding="utf-8")
    rows = [_row(), _row(url="https://a.example/api", baseline_status=403, mutation_status=200),
            _row(engine="ssrf-v1", **{"class": "ssrf"}, stable=False, mutation_status=429),
            _row(engine_classification="NOISE")]
    (rd / "detection" / "engine_signals.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    r = subprocess.run([sys.executable, str(SCRIPT), "--results-dir", str(rd)],
                       capture_output=True, text=True, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    refused = [json.loads(l) for l in (rd / "triage" / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    from_engine = [x for x in refused if x.get("source") == "detection/engine_signals.jsonl"]
    # 4 rows: one is a lead (403 -> 200), the other three are named refusals with a reason each.
    assert len(from_engine) == 3, from_engine
    leads = [json.loads(l) for l in (rd / "triage" / "leads.jsonl").read_text().splitlines() if l.strip()] \
        if (rd / "triage" / "leads.jsonl").exists() else []
    # A shipped lead carries the class as its `source` and the file as its evidence_path; the refusal rows carry the
    # file as `source`. Both have to be read the way the ledger writes them.
    shipped = [x for x in leads if x.get("evidence_path") == "detection/engine_signals.jsonl"]
    assert len(shipped) == 1 and shipped[0]["host"] == "a.example", shipped
