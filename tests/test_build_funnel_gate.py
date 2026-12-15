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
    """An empty tree is PARTIAL at best.

    This used to accept FUNNEL_OK as well, which made the case satisfiable by the
    wrong answer: the assertion could not tell a measured funnel from a gate that
    had nothing to look at.
    """
    (tmp_path / "live").mkdir()
    (tmp_path / "urls").mkdir()
    report = build(tmp_path)
    assert report["verdict"] == "PARTIAL", report
    assert report["inputs_absent"], report
    assert any("not measured" in r for r in report["reasons"]), report["reasons"]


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
