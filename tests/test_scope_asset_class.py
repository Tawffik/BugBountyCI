"""L-20: an enabled pattern carries the class word its record gives it, and says which kind of word that is.

The records already use one field for two things: on Intigriti programmes `tier` holds a brand cluster ("ICI PARIS XL")
and sometimes a priced tier ("Tier 5 wildcard"), and on HackerOne programmes `type` holds an asset type ("URL",
"Domain"). A pack that recorded the word without its kind could claim a brand cluster as a tier. So the authority
carries `asset_class` and `class_kind` together, and the kind is read from the word itself rather than from the platform,
because one programme's tier field already holds both.

Every case runs the script: the thing being tested is what the generated authority carries.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "scope_build.py"


def build(tmp_path, record):
    data = tmp_path / "scope-data"
    data.mkdir()
    (data / "approvals.yaml").write_text(
        "programs:\n- id: demo\n  approved: true\n  live: true\n  status: approved\n"
        "  source: https://example.test/policy\n  required_headers: []\n  records:\n  - demo\n"
        "  records_missing: []\n  enabled:\n  - pattern: '%s'\n    note: named by the record\n"
        "  excluded: []\n  exceptions: []\n" % record["in_scope_hosts"][0], encoding="utf-8")
    (data / "authoritative_scope.yaml").write_text(
        "version: 1\nprograms: []\nnon_host_assets: []\npending_decision: []\n", encoding="utf-8")
    rec = tmp_path / "programmes" / "demo"
    rec.mkdir(parents=True)
    (rec / "scope.json").write_text(json.dumps(record), encoding="utf-8")
    env = dict(os.environ, BB_SCOPE_DATA=str(data))
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--approvals", str(data / "approvals.yaml"),
         "--records", str(tmp_path / "programmes"), "--out", str(tmp_path / "out.yaml"),
         "--third-state-baseline", str(tmp_path / "base.json"), "--records-ref", "test-ref"],
        capture_output=True, text=True, env=env, cwd=str(REPO))
    assert result.returncode == 0, result.stdout + result.stderr
    doc = yaml.safe_load((tmp_path / "out.yaml").read_text(encoding="utf-8"))
    return [p for p in doc["programs"] if p["id"] == "demo"][0]["in_scope"][0]


def test_an_intigriti_brand_cluster_is_not_a_tier(tmp_path):
    item = build(tmp_path, {
        "slug": "demo", "platform": "Intigriti", "in_scope_hosts": ["www.ici.example"],
        "assets": [{"tier": "ICI PARIS XL", "covers": "www.ici.example, api.ici.example"}]})
    assert item["asset_class"] == "ICI PARIS XL"
    assert item["class_kind"] == "brand_cluster"


def test_an_intigriti_priced_tier_says_so(tmp_path):
    item = build(tmp_path, {
        "slug": "demo", "platform": "Intigriti", "in_scope_hosts": ["*.shop.example"],
        "assets": [{"tier": "Tier 5 wildcard", "covers": "*.shop.example"}]})
    assert item["asset_class"] == "Tier 5 wildcard"
    assert item["class_kind"] == "priced_tier"


def test_a_hackerone_asset_type_says_so(tmp_path):
    item = build(tmp_path, {
        "slug": "demo", "platform": "hackerone", "in_scope_hosts": ["*.demo.example"],
        "assets": [{"identifier": "*.demo.example", "type": "URL", "bounty": True}]})
    assert item["asset_class"] == "URL"
    assert item["class_kind"] == "asset_type"


def test_tier_not_rendered_is_its_own_kind(tmp_path):
    item = build(tmp_path, {
        "slug": "demo", "platform": "Intigriti", "in_scope_hosts": ["www.demo.example"],
        "assets": [{"tier": "Tier not rendered", "covers": "www.demo.example"}]})
    assert item["class_kind"] == "tier_not_rendered"


def test_a_record_with_no_class_word_marks_the_entry(tmp_path):
    item = build(tmp_path, {
        "slug": "demo", "platform": "hackerone", "in_scope_hosts": ["www.demo.example"],
        "assets": [{"identifier": "other.example", "type": "URL"}]})
    assert item.get("class_missing") is True
    assert "asset_class" not in item
