"""The reporter that makes a red run name itself."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from ci_pytest_report import parse_failures  # noqa: E402


SAMPLE = """\
......F..
=================================== FAILURES ===================================
___________________________ test_thing ____________________________

    def test_thing():
>       assert 1 == 2
E       assert 1 == 2
E        +  where 1 = len("a")

tests/test_thing.py:5: AssertionError
=========================== short test summary info ============================
FAILED tests/test_thing.py::test_thing - assert 1 == 2
FAILED tests/test_other.py::test_other
1 failed, 8 passed in 0.12s
"""


def test_parse_failures_reads_ids_and_messages():
    got = parse_failures(SAMPLE)
    assert got == [
        ("tests/test_thing.py::test_thing", "assert 1 == 2"),
        ("tests/test_other.py::test_other", ""),
    ]


def test_parse_failures_on_a_green_log():
    assert parse_failures("325 passed, 42 skipped in 13.26s\n") == []


def test_parse_failures_keeps_first_line_of_a_multiline_message():
    text = "FAILED tests/x.py::test_y - AssertionError: boom\n  more detail\n"
    assert parse_failures(text) == [("tests/x.py::test_y", "AssertionError: boom")]
