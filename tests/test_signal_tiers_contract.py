"""The tier ladder is one file. This test fails when the loader and the file disagree."""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.detection.hunter_queue_builder import PRIORITY_ORDER, TIERS_PATH  # noqa: E402

EXPECTED = {"HIGH_SIGNAL": 0, "CONFIRMED": 0, "IDOR-CANDIDATE": 1, "LEAD": 2, "INTERESTING": 3, "RESEARCH_CONTEXT": 5}


def test_the_ladder_lives_in_config_not_in_code():
    assert os.path.isfile(TIERS_PATH), "config/signal_tiers.json is missing"
    doc = json.load(open(TIERS_PATH, encoding="utf-8"))
    assert doc["rank"] == EXPECTED


def test_the_loader_reads_the_file_rather_than_a_copy():
    assert PRIORITY_ORDER == EXPECTED
    doc = json.load(open(TIERS_PATH, encoding="utf-8"))
    assert PRIORITY_ORDER == doc["rank"]
