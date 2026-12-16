import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import export_agent_handoff as ex
from lifecycle import validate_handoff as v  # noqa: E402


def make_results(tmp):
    r = Path(tmp) / "results" / "20261129"
    (r / "triage").mkdir(parents=True)
    (r / "live").mkdir()
    (r / "meta" / "phases").mkdir(parents=True)
    (r / "artifacts").mkdir()
    (r / "artifacts" / "diff1.json").write_bytes(b'{"diff": 1}')
    rows = [
        {"id": "L1", "dedupe_key": "idor:app.example.test:/api/o/1", "class": "idor", "host": "app.example.test",
         "severity": "HIGH", "confidence": "medium", "status": "reported", "evidence": "artifacts/diff1.json"},
        {"id": "L2", "dedupe_key": "ssrf:other.invalid", "class": "ssrf", "host": "other.invalid",
         "severity": "banana", "confidence": "???", "status": "verified_candidate", "evidence": ""},
        {"id": "L3", "dedupe_key": "x:escape", "class": "x", "host": "app.example.test",
         "severity": "banana", "confidence": "???", "evidence": "../../etc/passwd"},
        {"id": "L4", "dedupe_key": "x:mapped", "class": "x", "host": "app.example.test",
         "severity": "banana", "confidence": "???", "evidence": "artifacts/diff1.json"},
    ]
    (r / "triage" / "leads.jsonl").write_text("".join(json.dumps(x) + "\n" for x in rows))
    (r / "live" / "live.txt").write_text("app.example.test\nother.invalid\n")
    (r / "meta" / "phases" / "discovery.json").write_text(json.dumps({"status": "success"}))
    (r / "meta" / "phases" / "ssrf.json").write_text(json.dumps({"status": "weird-new-value"}))
    scope = Path(tmp) / "scope.txt"
    scope.write_text("# comment\nexample.test\n")
    return r, scope


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r, self.scope = make_results(self.tmp.name)
        self.h = ex.build(self.r, "example.test", "demo", "demo", self.scope, [], "http://run", authorized=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_bundle_is_valid_and_scope_matches_local_file(self):
        ex.validate(self.h, self.scope)
        self.assertEqual(self.h["schema_version"], "1.1")

    def test_lead_ids_follow_dedupe_key(self):
        for ld in self.h["leads"]:
            self.assertEqual(ld["id"], hashlib.sha256(ld["dedupe_key"].encode()).hexdigest()[:16])

    def test_evidence_hash_is_of_artifact_bytes(self):
        ev = self.h["evidence"]
        self.assertTrue(ev)
        self.assertEqual({e["ref"] for e in ev}, {"artifacts/diff1.json"})
        for e in ev:
            self.assertEqual(e["sha256"], hashlib.sha256(b'{"diff": 1}').hexdigest())
            self.assertNotEqual(e["sha256"], v.EMPTY_SHA256)

    def test_lead_without_artifact_has_no_evidence_row(self):
        # A lead whose evidence path leaves the results tree hashes nothing, and since 2026-12-15 a lead with no
        # evidence row is refused rather than shipped with `evidence_ref: []`.
        by = {l["dedupe_key"]: l for l in self.h["leads"]}
        self.assertNotIn("x:escape", by)
        self.assertTrue(all(l["evidence_ref"] for l in self.h["leads"]))

    def test_path_escape_is_not_hashed(self):
        refused = []
        h = ex.build(self.r, "example.test", "demo", "demo", self.scope, [], "http://run",
                     authorized=True, refused_out=refused)
        self.assertTrue(any(r["dedupe_key"] == "x:escape" and "no evidence" in r["reason"] for r in refused))
        self.assertFalse([e for e in h["evidence"] if ".." in e["ref"] or "passwd" in e["ref"]])

    def test_producer_cannot_set_gate_or_human_statuses(self):
        for ld in self.h["leads"]:
            self.assertIn(ld["status"], ex.PRODUCER_STATUSES)

    def test_enums_are_mapped_not_passed_through(self):
        by = {l["dedupe_key"]: l for l in self.h["leads"]}
        self.assertEqual(by["idor:app.example.test:/api/o/1"]["severity"], "high")
        self.assertEqual(by["x:mapped"]["severity"], "info")
        self.assertEqual(by["x:mapped"]["confidence"], "low")

    def test_out_of_scope_host_refuses_the_lead(self):
        # Until 2026-12-15 this kept the lead and removed the host, which is how a handoff arrived with 296 leads and
        # not one of them naming an asset. The lead is refused now, and the refusal says why.
        refused = []
        h = ex.build(self.r, "example.test", "demo", "demo", self.scope, [], "http://run",
                     authorized=True, refused_out=refused)
        by = {l["dedupe_key"]: l for l in h["leads"]}
        self.assertNotIn("ssrf:other.invalid", by)
        self.assertEqual(by["idor:app.example.test:/api/o/1"]["host"], "app.example.test")
        self.assertTrue(any(r["dedupe_key"] == "ssrf:other.invalid" and "out of scope" in r["reason"]
                            for r in refused))

    def test_phase_health_never_invents_ok(self):
        ph = self.h["run_meta"]["phase_health"]
        self.assertEqual(ph["discovery"], "OK")
        self.assertEqual(ph["ssrf"], "PARTIAL")

    def test_authorization_unknown_without_flag(self):
        h = ex.build(self.r, "example.test", "demo", "demo", self.scope, [], "", authorized=False)
        self.assertEqual(h["target_profile"]["authorization"], "UNKNOWN")

    def test_empty_scope_fails_closed(self):
        empty = Path(self.tmp.name) / "empty.txt"; empty.write_text("")
        h = ex.build(self.r, "example.test", "demo", "demo", empty, [], "", authorized=True)
        self.assertEqual(h["target_profile"]["authorization"], "UNKNOWN")
        self.assertTrue(all(a["scope_status"] == "unknown" for a in h["assets"]))
        # No scope data means no membership judgement: a lead that names a host keeps it, and one that names none is
        # still refused.
        self.assertTrue(all(l.get("host") for l in h["leads"]))

    def test_scope_file_changed_after_build_is_caught(self):
        self.scope.write_text("different.test\n")
        with self.assertRaises(ValueError):
            ex.validate(self.h, self.scope)

    def test_cli_writes_all_files(self):
        out = Path(self.tmp.name) / "out"
        rc = subprocess.run([sys.executable, str(SCRIPTS / "export_agent_handoff.py"), "--results", str(self.r), "--target", "example.test",
                             "--out", str(out), "--scope-file", str(self.scope), "--authorized",
                             "--scope-verdict", "ok"]).returncode
        self.assertEqual(rc, 0)
        for n in ("handoff.json", "target_profile.json", "assets.jsonl", "leads.jsonl", "evidence.json", "run_meta.json"):
            self.assertTrue((out / n).exists(), n)
        self.assertEqual(v.validate(json.loads((out / "handoff.json").read_text())), [])


if __name__ == "__main__":
    unittest.main()
