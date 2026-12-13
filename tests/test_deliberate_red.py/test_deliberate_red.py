"""Deliberate red, 2026-12-13.

Exists only to prove that a failing test turns the CI run red on the runner,
not only in a local run. Reverted in the next commit.
"""


def test_deliberate_red_for_the_record():
    assert 1 == 2, "deliberate failure: proving the suite turns CI red"
