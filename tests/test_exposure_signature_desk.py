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


    def test_multi_stage_sources(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td) / "results"
            for d in (
                "info_disclosure", "triage", "meta", "js", "source_maps",
                "github_exposure", "urls", "cloud",
            ):
                (rd / d).mkdir(parents=True)
            # probe with body
            (rd / "info_disclosure" / "probe_results.jsonl").write_text(
                json.dumps({
                    "url": "https://app.example.com/.git/config",
                    "path": "/.git/config",
                    "status_code": 200,
                    "body": "[core]\nrepositoryformatversion = 0\n",
                    "family": "git_config",
                }) + "\n",
                encoding="utf-8",
            )
            # SPA must not become signature
            (rd / "info_disclosure" / "derived_probes.jsonl").write_text(
                json.dumps({
                    "url": "https://app.example.com/.env",
                    "disposition": "SPA_CATCHALL",
                    "body_sample": "<!DOCTYPE html><html><body>x</body></html>",
                    "family": "env",
                }) + "\n",
                encoding="utf-8",
            )
            (rd / "source_maps" / "found.txt").write_text(
                "https://app.example.com/static/app.js.map\n", encoding="utf-8"
            )
            (rd / "js" / "secrets_high.txt").write_text(
                "https://app.example.com/static/app.js#AKIA_hint\n", encoding="utf-8"
            )
            (rd / "github_exposure" / "candidates.jsonl").write_text(
                json.dumps({
                    "html_url": "https://github.com/org/repo/blob/main/.env",
                    "repo": "org/repo",
                    "path": ".env",
                    "query_id": "env",
                }) + "\n",
                encoding="utf-8",
            )
            (rd / "urls" / "priority_high.txt").write_text(
                "https://app.example.com/swagger.json\nhttps://app.example.com/home\n",
                encoding="utf-8",
            )
            report = desk.build(rd, ROOT)
            stages = report.get("by_stage") or {}
            self.assertIn("info_disclosure_probe", stages)
            self.assertIn("source_maps", stages)
            self.assertIn("javascript", stages)
            self.assertIn("github_exposure", stages)
            # SPA env excluded from signature
            sig_urls = [i["url"] for i in report.get("signature_items") or []]
            self.assertTrue(any(".git/config" in u for u in sig_urls))
            self.assertFalse(any(u.endswith("/.env") for u in sig_urls))


if __name__ == "__main__":
    unittest.main()
