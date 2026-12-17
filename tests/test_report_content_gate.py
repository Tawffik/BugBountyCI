"""The emptiness test must read raw bodies, not the wrapped blocks that go into the prompt.

A run that always reports something is a worse failure than one that reports nothing, and it looks like success. Two
sides are pinned here: the gate refuses a placeholder rather than answering about it, and no step in the workflow
hands it one.
"""
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import report_content_gate  # noqa: E402

WORKFLOW = REPO / ".github/workflows/zero-track-hunter.yml"


def test_every_source_empty_is_nothing_to_report():
    assert report_content_gate.has_findings(["", "N/A", "[]", "No IDOR findings"]) is False


def test_one_real_source_is_something_to_report():
    assert report_content_gate.has_findings(["", "N/A", '{"xss": 2}']) is True


def test_a_wrapped_block_marker_is_refused_rather_than_counted_as_a_finding():
    """This is the exact mistake the door introduced: the phase's own variables became placeholders. Before, they held
    the body, so `v.strip() not in empty_markers` was True for every source and every run claimed findings."""
    with pytest.raises(report_content_gate.PlaceholderInEmptinessTest):
        report_content_gate.has_findings(["", "<<<CTX3>>>"])


def test_the_markers_each_caller_used_are_both_covered():
    # the report step's rf returns "N/A" for a missing file, the chain step's returns ""
    assert report_content_gate.has_findings(["N/A"]) is False
    assert report_content_gate.has_findings([""]) is False


def test_no_step_decides_emptiness_from_the_values_that_go_into_the_prompt():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "has=any(" not in text, "a step computes emptiness itself instead of through report_content_gate"
    for step in ("🧬 AI Agent Phase 6: Chain Analysis", "📋 AI Final Security Report"):
        start = text.index(f'- name: "{step}"')
        end = text.index('- name: "', start + 10)
        body = text[start:end]
        assert "report_content_gate.has_findings(" in body, step
        # the values it hands over come from RAW, never from the placeholder variables
        for call in re.findall(r"report_content_gate\.has_findings\(([^\n]*)\)", body):
            assert "RAW.get(" in call or call.strip() == "core", f"{step} passes {call!r}"
        if "core=[RAW.get(" in body:
            continue
        assert "RAW.get(" in body, step
