"""A report that still reads like a template must not be exported.

Run 49745194096 exported `ai/security_report.md` as the run's Professional Report with
`**Prepared by:** [Your Name], Senior Bug-Bounty Hunter` on line 16, and five `[UNVERIFIED]` URLs.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import report_guard as rg  # noqa: E402

BANNER = "> AI-generated narrative. The prose below was written by an LLM and is not independently verified.\n\n"


def test_the_real_placeholder_is_refused():
    text = "# Report\n\n**Prepared by:** [Your Name], Senior Bug-Bounty Hunter\n"
    problems = rg.check_text(text, "api.example.fr")
    assert any("placeholder author" in r for _, r, _ in problems), problems


def test_an_unexplained_unverified_marker_is_refused():
    problems = rg.check_text("# Report\n\nGET https://x.example/a [UNVERIFIED]\n", "x.example")
    assert any("no banner" in r for _, r, _ in problems), problems


def test_the_same_marker_under_its_banner_is_accepted():
    problems = rg.check_text(BANNER + "# Report\n\nGET https://x.example/a [UNVERIFIED]\n", "x.example")
    assert problems == [], problems


def test_an_empty_report_is_refused():
    problems = rg.check_text("just prose, no headings\n", "x.example")
    assert any("no headings" in r for _, r, _ in problems), problems


def test_a_report_that_does_not_name_its_target_is_refused():
    problems = rg.check_text("# Report\n\nnothing about the host\n", "api.example.fr")
    assert any("does not name its own target" in r for _, r, _ in problems), problems


def test_one_refusal_per_line_not_one_per_pattern():
    problems = rg.check_text("# Report\n**Prepared by:** [Your Name]\n", "x.example")
    assert len([p for p in problems if p[0] == 2]) == 1, problems
