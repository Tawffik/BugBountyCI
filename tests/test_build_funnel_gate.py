"""Offline tests for scripts/build_funnel_gate.py (RRP-3)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from build_funnel_gate import build, render_md  # noqa: E402


def test_starved_uro_pattern(tmp_path: Path) -> None:
    (tmp_path / "urls").mkdir()
    (tmp_path / "urls" / "wayback.txt").write_text("http://a.example/1\n" * 10)
    (tmp_path / "urls" / "all.txt").write_text("")  # empty merge
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "live.txt").write_text("https://a.example\n")
    report = build(tmp_path)
    assert report["verdict"] == "STARVED"
    assert any("wayback" in r.lower() or "uro" in r.lower() or "empty" in r.lower() for r in report["reasons"])
    md = render_md(report)
    assert "STARVED" in md


def test_dns_error(tmp_path: Path) -> None:
    (tmp_path / "subdomains").mkdir()
    (tmp_path / "subdomains" / "all_subs.txt").write_text("a.example\nb.example\n")
    (tmp_path / "subdomains" / "resolved.txt").write_text("")
    report = build(tmp_path)
    assert report["verdict"] == "ERROR"


def test_partial_thin_surface(tmp_path: Path) -> None:
    (tmp_path / "live").mkdir()
    (tmp_path / "urls").mkdir()
    # no live, no urls, no subs → PARTIAL thin
    report = build(tmp_path)
    assert report["verdict"] in {"PARTIAL", "FUNNEL_OK"}


def test_every_count_row_carries_what_the_number_is(tmp_path: Path) -> None:
    """A bare 15,356 is read as progress. The row has to say the URLs were collected and not fetched."""
    (tmp_path / "urls").mkdir()
    (tmp_path / "urls" / "all.txt").write_text("http://a.example/1\n" * 7)
    (tmp_path / "urls" / "wayback.txt").write_text("")
    (tmp_path / "urls" / "gau.txt").write_text("")
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "live.txt").write_text("http://a.example\n")
    md = render_md(build(tmp_path))
    assert "| Metric | Value | State |" in md
    assert "| urls/all.txt lines | 7 | collected, not fetched |" in md
    assert "| gau lines | 0 | none returned |" in md
    assert "| wayback lines | 0 | none returned |" in md
    # no row may be a bare number in the third column
    for line in md.splitlines():
        if line.startswith("| ") and line.count("|") == 4 and "Metric" not in line:
            assert line.split("|")[3].strip(), line


def test_gate_0_says_which_scope_authority_the_run_decided_with(tmp_path: Path) -> None:
    """Seeded 2026-12-15: the authority's records_ref and built_on were read by nobody."""
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "scope_provenance.json").write_text(
        '{"source": "secret-copy", "records_ref": "6d40de020", "built_on": "2026-12-15",'
        ' "age_days": 0, "patterns": 100, "sha256": "fe7bf7d552edc28b8edaf77dcbd3da7b1e48a5e0a188d7786231f4478eaa7953"}')
    report = build(tmp_path)
    md = render_md(report)
    assert "| records_ref | `6d40de020` |" in md
    assert "| built_on | `2026-12-15` |" in md
    assert "| source | `secret-copy` |" in md
    assert any("secret" in r for r in report["reasons"]), report["reasons"]


def test_a_stale_authority_is_named_in_the_reasons(tmp_path: Path) -> None:
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "scope_provenance.json").write_text(
        '{"source": "clone", "records_ref": "abc123", "built_on": "2026-01-01", "age_days": 300, "patterns": 3}')
    report = build(tmp_path)
    assert any("narrowed" in r for r in report["reasons"]), report["reasons"]


def test_an_unrecorded_authority_is_named_in_the_reasons(tmp_path: Path) -> None:
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "scope_provenance.json").write_text('{"source": "clone", "records_ref": ""}')
    report = build(tmp_path)
    assert any("records_ref" in r for r in report["reasons"]), report["reasons"]


def test_gate_0_says_when_the_provenance_was_never_recorded(tmp_path: Path) -> None:
    md = render_md(build(tmp_path))
    assert "not recorded for this run" in md
