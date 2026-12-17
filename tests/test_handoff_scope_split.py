#!/usr/bin/env python3
"""The handoff must not ship an address the programme's written scope does not cover, and must not count a host
the run never resolved.

Run 50019432970 produced `agent-handoff/openfinance.ifood.com.br/assets.jsonl` with 83 rows: 10 in-scope hosts and
73 raw CDN edge addresses marked `out_of_scope` in the same file, in the same row shape. It also counted
onlinedoctor, photo and www as in-scope assets when the only thing that had ever named them was a URL string inside
a page: no subdomain file, no resolve, no probe. A handoff is what the next lane reads before it acts, so the first
is how a machine probes something nobody approved and the second is how a surface of 7 becomes a surface of 10.

These tests pin the split, the refusal, and three things that are easy to break while doing it: truncation must be
measured against the assets we would have shipped, `known_hosts` must stay the whole inventory, and the inventory
gate must still bite once the shipped list can be empty.

Run: python3 test_handoff_scope_split.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

# The module imports `inventory` (one reader for what the run discovered) and, inside validate(), the shared
# lifecycle schema. Neither is needed to exercise build() or the refusal, and neither ships with this test.
_stub = types.ModuleType("inventory")
_stub.read = lambda results: {"hosts": {}}          # replaced per test
# Scoped, not setdefault: leaving this stub in sys.modules for the rest of the session made
# tests/test_lead_stage.py read an empty inventory and fail when the suite ran together.
_previous_inventory = sys.modules.get("inventory")
sys.modules["inventory"] = _stub
try:
    _MODULE = next(c for c in (HERE.parent / "scripts" / "export_agent_handoff.py", HERE / "export_agent_handoff.py") if c.exists())
    _spec = importlib.util.spec_from_file_location("export_agent_handoff_under_test", _MODULE)
    handoff_mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(handoff_mod)
finally:
    if _previous_inventory is None:
        sys.modules.pop("inventory", None)
    else:
        sys.modules["inventory"] = _previous_inventory

IN_SCOPE = [f"h{i}.openfinance.example.com" for i in range(10)]
OUT_OF_SCOPE_IPS = [f"203.0.113.{i}" for i in range(73)]      # TEST-NET-3, never a real address


def inventory_of(hosts, endpoint_only=()):
    """`endpoint_only` hosts are the ones the run only ever met as the host part of a URL."""
    inv = {}
    for h in hosts:
        inv[h] = {"state": "endpoint" if h in endpoint_only else "discovered", "sources": ["urls/all.txt"]}
    return inv


def run_build(hosts, scope_lines, leads=None, asset_limit=None, endpoint_only=()):
    """build() over a throwaway results dir, with the inventory stubbed."""
    handoff_mod.inventory.read = lambda results: {"hosts": inventory_of(hosts, endpoint_only)}
    saved_limit = handoff_mod.ASSET_LIMIT
    if asset_limit is not None:
        handoff_mod.ASSET_LIMIT = asset_limit
    try:
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results" / "1-1"
            results.mkdir(parents=True)
            scope_file = None
            if scope_lines is not None:
                scope_file = Path(tmp) / "scope.txt"
                scope_file.write_text("\n".join(scope_lines) + "\n", encoding="utf-8")
            if leads:
                (results / "triage").mkdir()
                (results / "triage" / "leads.jsonl").write_text(
                    "".join(json.dumps(r) + "\n" for r in leads), encoding="utf-8")
            out_of_scope: list = []
            unresolved: list = []
            refused: list = []
            handoff = handoff_mod.build(
                results, "openfinance.example.com", "unknown", "example",
                scope_file, [], "", False, refused_out=refused,
                out_of_scope_out=out_of_scope, unresolved_out=unresolved)
            return handoff, out_of_scope, unresolved, refused
    finally:
        handoff_mod.ASSET_LIMIT = saved_limit


class ScopeSplit(unittest.TestCase):
    def test_out_of_scope_hosts_never_enter_the_asset_list(self):
        handoff, out_of_scope, _, _ = run_build(IN_SCOPE + OUT_OF_SCOPE_IPS, ["openfinance.example.com"])
        shipped = [a["host"] for a in handoff["assets"]]
        self.assertEqual(len(shipped), len(IN_SCOPE), "only the in-scope hosts ship")
        self.assertTrue(all(a["scope_status"] == "in_scope" for a in handoff["assets"]))
        for ip in OUT_OF_SCOPE_IPS:
            self.assertNotIn(ip, shipped, "an address the scope does not cover must not be an asset")
        self.assertEqual(len(out_of_scope), len(OUT_OF_SCOPE_IPS), "the excluded hosts are kept, not dropped")
        self.assertTrue(all(a["scope_status"] == "out_of_scope" for a in out_of_scope))
        self.assertEqual(handoff["run_meta"]["x"]["assets_out_of_scope"], len(OUT_OF_SCOPE_IPS))

    def test_no_scope_data_is_unknown_not_out_of_scope(self):
        handoff, out_of_scope, _, _ = run_build(IN_SCOPE + OUT_OF_SCOPE_IPS[:3], None)
        self.assertEqual(len(handoff["assets"]), len(IN_SCOPE) + 3, "no scope data refuses nothing")
        self.assertTrue(all(a["scope_status"] == "unknown" for a in handoff["assets"]))
        self.assertEqual(out_of_scope, [], "an empty scope file is no data, not a verdict")

    def test_a_host_only_ever_seen_in_a_url_is_not_an_asset(self):
        url_only = ["onlinedoctor.openfinance.example.com", "photo.openfinance.example.com"]
        handoff, _, unresolved, _ = run_build(
            IN_SCOPE + url_only, ["openfinance.example.com"], endpoint_only=url_only)
        shipped = [a["host"] for a in handoff["assets"]]
        for host in url_only:
            self.assertNotIn(host, shipped, "a host nothing resolved is not part of the surface")
        self.assertEqual([a["host"] for a in unresolved], url_only, "kept with the reason, not dropped")
        self.assertEqual(handoff["run_meta"]["x"]["assets_unresolved"], len(url_only))
        self.assertEqual(len(shipped), len(IN_SCOPE))

    def test_a_lead_on_an_unresolved_host_is_refused_by_name(self):
        url_only = ["photo.openfinance.example.com"]
        leads = [{"host": url_only[0], "class": "exposure", "dedupe_key": "k3",
                  "evidence": "info_disclosure/probe_results.jsonl"}]
        handoff, _, _, refused = run_build(
            IN_SCOPE + url_only, ["openfinance.example.com"], leads=leads, endpoint_only=url_only)
        self.assertEqual(handoff["leads"], [])
        self.assertEqual([r["code"] for r in refused], ["unresolved_host"])
        self.assertIn("never resolved", refused[0]["reason"])

    def test_truncation_counts_what_would_have_shipped(self):
        # 10 in scope, 73 excluded, limit 2000: nothing was truncated. Before the split, `len(inv) > len(assets)`
        # was true here, so every run that saw a CDN edge marked its own inventory PARTIAL.
        handoff, _, _, _ = run_build(IN_SCOPE + OUT_OF_SCOPE_IPS, ["openfinance.example.com"])
        self.assertFalse(handoff["run_meta"]["x"]["assets_truncated"])
        # A real truncation still reports itself.
        handoff, _, _, _ = run_build(IN_SCOPE + OUT_OF_SCOPE_IPS, ["openfinance.example.com"], asset_limit=2)
        self.assertEqual(len(handoff["assets"]), 2)
        self.assertTrue(handoff["run_meta"]["x"]["assets_truncated"])

    def test_a_lead_on_an_out_of_scope_host_is_refused_by_name(self):
        leads = [{"host": OUT_OF_SCOPE_IPS[0], "class": "exposure", "dedupe_key": "k1",
                  "evidence": "info_disclosure/probe_results.jsonl"}]
        handoff, _, _, refused = run_build(IN_SCOPE + OUT_OF_SCOPE_IPS, ["openfinance.example.com"], leads=leads)
        self.assertEqual(handoff["leads"], [])
        self.assertEqual([r["code"] for r in refused], ["out_of_scope"])
        self.assertIn("host out of scope", refused[0]["reason"])

    def test_an_unknown_host_is_still_refused_when_nothing_is_in_scope(self):
        # The in-scope asset list can now be empty, and the old guard was `if assets and host not in known_hosts`,
        # which would have let any host through that gate. known_hosts is the inventory, so it still bites.
        leads = [{"host": "ghost.openfinance.example.com", "class": "exposure", "dedupe_key": "k2",
                  "evidence": "info_disclosure/probe_results.jsonl"}]
        handoff, _, _, refused = run_build(OUT_OF_SCOPE_IPS, ["openfinance.example.com"], leads=leads)
        self.assertEqual(handoff["assets"], [], "nothing in scope means no assets, not 73 IPs")
        self.assertEqual([r["code"] for r in refused], ["not_an_asset"])

    def test_only_out_of_scope_hosts_refuses_the_export(self):
        handoff, out_of_scope, _, _ = run_build(OUT_OF_SCOPE_IPS, ["openfinance.example.com"])
        self.assertTrue(handoff_mod.no_authorised_asset(handoff, out_of_scope))
        handoff, out_of_scope, _, _ = run_build(IN_SCOPE + OUT_OF_SCOPE_IPS, ["openfinance.example.com"])
        self.assertFalse(handoff_mod.no_authorised_asset(handoff, out_of_scope),
                         "one authorised asset is enough to hand off")

    def test_main_exits_2_and_writes_no_handoff(self):
        handoff_mod.inventory.read = lambda results: {"hosts": inventory_of(OUT_OF_SCOPE_IPS)}
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results" / "1-1"
            results.mkdir(parents=True)
            scope = Path(tmp) / "scope.txt"
            scope.write_text("openfinance.example.com\n", encoding="utf-8")
            out = Path(tmp) / "handoff"
            argv = sys.argv
            sys.argv = ["export_agent_handoff.py", "--results", str(results), "--target",
                        "openfinance.example.com", "--out", str(out), "--scope-file", str(scope),
                        "--authorized"]
            try:
                code = handoff_mod.main()
            finally:
                sys.argv = argv
            self.assertEqual(code, 2)
            self.assertFalse((out / "handoff.json").exists(), "a refusal is not a handoff")
            self.assertFalse((out / "assets.jsonl").exists(), "an empty asset list reads as nothing to do")
            refusal = (out / "REFUSED.md").read_text(encoding="utf-8")
            self.assertIn("no authorised asset to hand off", refusal)

    def test_asset_scope_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.txt"
            scope.write_text("*.openfinance.example.com\n", encoding="utf-8")
            self.assertEqual(handoff_mod.asset_scope_status("a.openfinance.example.com", scope, True), "in_scope")
            self.assertEqual(handoff_mod.asset_scope_status("203.0.113.1", scope, True), "out_of_scope")
            self.assertEqual(handoff_mod.asset_scope_status("203.0.113.1", None, False), "unknown")




class PhaseHealthRollup(unittest.TestCase):
    """The rollup must never contradict the phase file it summarises."""

    def test_raw_carries_the_word_the_phase_said(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results" / "1-1"
            phases = results / "meta" / "phases"
            phases.mkdir(parents=True)
            (phases / "asn_discovery.json").write_text(
                json.dumps({"phase": "asn_discovery", "status": "blocked_by_environment"}), encoding="utf-8")
            (phases / "tls_absorb.json").write_text(
                json.dumps({"phase": "tls_absorb", "status": "EMPTY"}), encoding="utf-8")
            (phases / "vulnerable_components.json").write_text(
                json.dumps({"phase": "vulnerable_components", "status": "not_applicable"}), encoding="utf-8")
            # The ifood run's scope_use_check file: a raw newline inside a JSON string, so it does not parse.
            (phases / "scope_use_check.json").write_text(
                '{"phase":"scope_use_check","status":"ok","detail":"candidates=14 kept=14 dropped=0\n0"}',
                encoding="utf-8")
            coarse = handoff_mod.read_phase_health(results)
            raw = handoff_mod.read_phase_health_raw(results)
            # The four-state rollup the shared schema allows stays what it was.
            self.assertEqual(coarse["asn_discovery"], "PARTIAL")
            self.assertEqual(coarse["scope_use_check"], "ERROR")
            # And the word the phase actually said travels beside it, so the contradiction is readable.
            self.assertEqual(raw["asn_discovery"], "blocked_by_environment")
            self.assertEqual(raw["tls_absorb"], "EMPTY")
            self.assertEqual(raw["vulnerable_components"], "not_applicable")
            self.assertTrue(raw["scope_use_check"].startswith("UNPARSEABLE:"), raw["scope_use_check"])

    def test_a_phase_file_with_no_status_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "results" / "1-1"
            phases = results / "meta" / "phases"
            phases.mkdir(parents=True)
            (phases / "empty.json").write_text('{"phase":"empty"}', encoding="utf-8")
            self.assertTrue(handoff_mod.read_phase_health_raw(results)["empty"].startswith("UNSTATED:"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
