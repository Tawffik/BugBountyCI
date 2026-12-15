"""A run that does not know its authorisation basis must not start.

Run 49587074035's handoff carries `"authorization": "UNKNOWN"` and `"program": ""` beside a pinned scope hash: it could
prove which scope it worked and not on what authority. These cases are the guard.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import authorization_basis as ab  # noqa: E402


def test_a_named_programme_with_its_written_scope_may_start(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n")
    ok, reason = ab.verdict(str(scope), "example", True)
    assert ok, reason
    assert "2 scope entries" in reason


def test_no_scope_file_refuses(tmp_path):
    ok, reason = ab.verdict(str(tmp_path / "absent.txt"), "example", True)
    assert not ok and "no scope file" in reason


def test_an_empty_scope_refuses(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("# only a comment\n")
    ok, reason = ab.verdict(str(scope), "example", True)
    assert not ok and "lists nothing" in reason


def test_a_scope_with_no_programme_refuses(tmp_path):
    # The defect in the artifact: the scope is pinned and the programme is "".
    scope = tmp_path / "scope.txt"
    scope.write_text("example.com\n")
    ok, reason = ab.verdict(str(scope), "", True)
    assert not ok and "no programme named" in reason


def test_a_scope_this_estate_wrote_is_not_an_authorisation(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("example.com\n")
    ok, reason = ab.verdict(str(scope), "example", False)
    assert not ok and "not declared as the programme's written scope" in reason


def test_the_cli_exits_one_on_refusal(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("example.com\n")
    assert ab.main(["--scope-file", str(scope), "--program", "example"]) == 1
    assert ab.main(["--scope-file", str(scope), "--program", "example", "--authorized"]) == 0
