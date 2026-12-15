"""The coverage record has to say which target it describes.

Run 49587074035's `recon/COVERAGE-2026-12-15.md` opened with `# Recon coverage - None, 2026-12-15`: the workflow calls
the stage with `--domain` and no `--target` (zero-track-hunter.yml:1010), and the code read `args.target`. The artefact
that exists to say what was searched did not say what it searched.
"""
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import recon_stage as rs  # noqa: E402


def test_the_label_is_the_target_when_one_is_given():
    assert rs._target_label(SimpleNamespace(target="tiktok.com", domain="tiktok.com")) == "tiktok.com"


def test_the_label_falls_back_to_the_domain_when_no_target_is_given():
    # The defect: this answered None, and the title said "Recon coverage - None".
    assert rs._target_label(SimpleNamespace(target=None, domain="tiktok.com")) == "tiktok.com"


def test_the_label_is_never_none():
    assert rs._target_label(SimpleNamespace(target=None, domain="example.com")) != "None"
