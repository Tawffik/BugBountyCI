import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.detection.cloud_exposure_engine import (
    classify_body,
    classify_provider,
    disposition_from_class,
    run,
)


def test_provider_s3_and_cf():
    assert classify_provider("mybucket.s3.amazonaws.com")[0] == "s3"
    assert classify_provider("d111111abcdef8.cloudfront.net")[0] == "cloudfront"
    assert classify_provider("storage.googleapis.com")[0] == "gcs"


def test_body_listing_vs_denied():
    rc, _ = classify_body(200, "<ListBucketResult xmlns=><Contents><Key>a</Key></Contents>", "")
    assert rc == "listing_evidence"
    rc, _ = classify_body(403, "<Error><Code>AccessDenied</Code></Error>", "")
    assert rc == "access_denied"
    assert disposition_from_class("access_denied", "name_guess") == "provider_clue"
    assert disposition_from_class("listing_evidence", "urls/all.txt") == "content_supported"


def test_run_passive_no_crash():
    with tempfile.TemporaryDirectory() as td:
        rd = Path(td)
        (rd / "urls").mkdir()
        (rd / "urls" / "all.txt").write_text(
            "https://example-target-assets.s3.amazonaws.com/app.js\n"
            "https://cdn.other-company.com/x\n"
        )
        summary = run(str(rd), "example-target.com", enable_active=False)
        assert summary["auto_confirmed"] == 0
        assert (rd / "detection" / "cloud_exposure_findings.jsonl").is_file()
        for line in (rd / "detection" / "cloud_exposure_findings.jsonl").read_text().splitlines():
            row = json.loads(line)
            assert row.get("never_auto_confirmed") is True
            assert row.get("final_disposition") != "confirmed"


def test_403_not_confirmed_disposition():
    assert disposition_from_class("access_denied", "urls/all.txt") == "provider_clue"


def test_a_name_guess_bucket_is_never_probed_even_when_active_is_on(monkeypatch):
    """The test for "this must not contact a host" must not be able to contact one. `active_probe` is replaced
    with a function that fails the moment it is called, so the assertion holds whether the refusal is in the
    disposition or not - the first version of this test ran against the old code and made ten real requests to
    `ifood*.s3.amazonaws.com` and `storage.googleapis.com`, which is the defect demonstrating itself."""
    import pipeline.detection.cloud_exposure_engine as engine
    probed = []

    def _must_not_run(url, timeout=8.0):
        probed.append(url)
        raise AssertionError("a name-guess bucket was probed: %s" % url)

    monkeypatch.setattr(engine, "active_probe", _must_not_run)
    """A bucket name composed from the programme's name is not a scope entry. Run 50057082301 wrote 20 of them
    into a findings file and every one carried `probe: null` - but only because the target was dispatched as
    `www.ifood.com.br`, whose first label is `www`, so `"www" in "ifood.s3.amazonaws.com"` was false. Dispatched
    as `ifood.com.br` the same code would have probed twelve third-party hosts. The refusal has to come from the
    disposition, not from the accident of which label the operator typed."""
    with tempfile.TemporaryDirectory() as td:
        rd = Path(td)
        (rd / "urls").mkdir()
        (rd / "urls" / "all.txt").write_text("https://www.ifood.com.br/\n")
        run(str(rd), "ifood.com.br", enable_active=True, max_probes=12)
        rows = [json.loads(l) for l in
                (rd / "detection" / "cloud_exposure_findings.jsonl").read_text().splitlines() if l.strip()]
        guessed = [r for r in rows if r.get("scope_disposition") == "name_guess"]
        assert guessed, "the name-guess candidates must still be recorded, only never probed"
        for row in guessed:
            assert row.get("probe") is None, row["host"]
            assert row.get("execution_status") == "passive_only", row["host"]
            assert row.get("probe_refused"), row["host"]
            assert "name_guess" in row["probe_refused"]
        assert probed == [], "no probe may be attempted for a name guess: %r" % (probed,)


def test_the_summary_says_what_the_findings_are_before_a_reader_treats_them_as_facts():
    """The 20 rows run 50057082301 wrote were names, not observations. A reader who does not know that reads
    `ifood-backup.s3.amazonaws.com` as something the estate found. The summary carries the sentence."""
    with tempfile.TemporaryDirectory() as td:
        rd = Path(td)
        (rd / "urls").mkdir()
        (rd / "urls" / "all.txt").write_text("https://www.ifood.com.br/\n")
        summary = run(str(rd), "ifood.com.br", enable_active=False)
        said = summary.get("what_this_is") or ""
        assert "name_guess" in said
        assert "not a scope entry" in said
        assert "nothing was requested" in said
        assert summary["auto_confirmed"] == 0
