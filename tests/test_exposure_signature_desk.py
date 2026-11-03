#!/usr/bin/env python3
"""Unit + offline data-flow tests for Exposure Signature Desk."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from classify_info_disclosure_body import classify_fixed_path_body  # noqa: E402
import run_exposure_signature_desk as desk  # noqa: E402


class ClassifierNewFamilies(unittest.TestCase):
    def test_git_config_nuclei_style(self):
        body = "[core]\nrepositoryformatversion = 0\n[remote \"origin\"]\nurl = https://x/y.git\n"
        r = classify_fixed_path_body("/.git/config", body)
        self.assertEqual(r["disposition"], "CONTENT_SUPPORTED")
        self.assertTrue(r["never_confirmed"])

    def test_git_config_spa_rejected(self):
        body = "<!DOCTYPE html><html><body><div id='root'></div></body></html>"
        r = classify_fixed_path_body("/.git/config", body)
        self.assertEqual(r["disposition"], "SPA_CATCHALL")

    def test_swagger(self):
        body = '{"openapi":"3.0.0","paths":{"/users":{}}}'
        r = classify_fixed_path_body("/openapi.json", body)
        self.assertEqual(r["disposition"], "CONTENT_SUPPORTED")
        self.assertEqual(r["expected_family"], "swagger")

    def test_actuator_env(self):
        body = '{"activeProfiles":["prod"],"propertySources":[{"name":"applicationConfig"}]}'
        r = classify_fixed_path_body("/actuator/env", body, content_type="application/json")
        self.assertEqual(r["disposition"], "CONTENT_SUPPORTED")

    def test_source_map(self):
        body = '{"version":3,"sources":["app.tsx"],"mappings":"AAAA"}'
        r = classify_fixed_path_body("/static/js/main.js.map", body)
        self.assertEqual(r["disposition"], "CONTENT_SUPPORTED")

    def test_env_html_rejected(self):
        body = "<html><head></head><body>Welcome</body></html>"
        r = classify_fixed_path_body("/.env", body)
        self.assertIn(r["disposition"], ("SPA_CATCHALL", "INCONCLUSIVE", "MALFORMED"))


class ExposureDeskFlow(unittest.TestCase):
    def test_data_flow_signature_to_artifacts(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td) / "results"
            idir = rd / "info_disclosure"
            idir.mkdir(parents=True)
            (rd / "triage").mkdir(parents=True)
            (rd / "meta").mkdir(parents=True)

            # Simulated derived probe with body
            row = {
                "url": "https://app.example.com/.git/HEAD",
                "disposition": "CONTENT_SUPPORTED",
                "family": "git_head",
                "reasons": ["git_head_ref_or_sha"],
                "body_sample": "ref: refs/heads/main\n",
            }
            (idir / "derived_probes.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
            (idir / "git_exposure.txt").write_text(
                "https://app.example.com/.git/HEAD\nhttps://cdn.example.com/.git/HEAD\n",
                encoding="utf-8",
            )

            report = desk.build(rd, ROOT)
            self.assertGreaterEqual(report["counts"]["signature_match"], 1)
            sig_urls = [i["url"] for i in report["signature_items"]]
            self.assertIn("https://app.example.com/.git/HEAD", sig_urls)
            self.assertTrue(all(i.get("never_confirmed") for i in report["items"]))

            # Write via main path
            rc = desk.main.__wrapped__ if False else 0  # placate linters
            import subprocess

            p = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "run_exposure_signature_desk.py"),
                    "--results-dir",
                    str(rd),
                    "--repo-root",
                    str(ROOT),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue((rd / "triage" / "EXPOSURE_SIGNATURES.md").is_file())
            self.assertTrue((rd / "meta" / "exposure_desk.json").is_file())
            self.assertTrue((rd / "triage" / "EXPOSURE_DESK.jsonl").is_file())

            # Easy wins consumes desk
            sys.path.insert(0, str(SCRIPTS))
            import build_easy_wins as ew

            ew_report = ew.build(rd)
            kinds = [i.get("kind") for i in ew_report.get("items") or []]
            self.assertIn("exposure_signature", kinds)


if __name__ == "__main__":
    unittest.main()
