"""The gate refuses an authority it cannot trace to the records it summarises.

Seeded for 2026-12-15: `scope-data/README.md` already said a build marked `unrecorded` is "not the copy
that belongs here", and nothing refused one. The gate decides live traffic with that file.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scope"))
import check_lanes as c  # noqa: E402


def _authority(tmp_path, generated: str):
    p = tmp_path / "authoritative_scope.yaml"
    p.write_text("version: 2\n" + generated +
                 "programs:\n- id: example\n  live: true\n  in_scope:\n  - pattern: example.com\n")
    return str(p)


def test_a_recorded_build_passes(tmp_path):
    path = _authority(tmp_path, "generated:\n  records_ref: 6d40de020\n  built_on: '2026-12-15'\n")
    assert c.self_check(path) == []


def test_an_unrecorded_build_is_refused(tmp_path):
    path = _authority(tmp_path, "generated:\n  records_ref: unrecorded\n  built_on: '2026-12-15'\n")
    errs = c.self_check(path)
    assert any("records_ref" in e for e in errs), errs


def test_a_build_with_no_provenance_block_is_refused(tmp_path):
    path = _authority(tmp_path, "")
    errs = c.self_check(path)
    assert any("records_ref" in e for e in errs), errs
