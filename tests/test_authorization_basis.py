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


def test_a_published_scope_authorises_only_the_programme_it_names(tmp_path):
    # 2026-12-16: the guard printed "1322 scope entries for doctolib" and then "1322 scope entries for aswatson" from
    # the same file in the same minute. It counted the file and checked that a name had been supplied. A name is not a
    # scope: the workflow hands it published_scope.yaml, which carries every approved programme's hosts.
    scope = tmp_path / "published_scope.yaml"
    scope.write_text(
        "hosts:\n"
        "- host: www.one.example\n"
        "  program: one\n"
        "  in_scope: true\n"
        "- host: www.two.example\n"
        "  program: two\n"
        "  in_scope: true\n"
        "- host: api.two.example\n"
        "  program: two\n"
        "  in_scope: true\n"
    )
    ok, reason = ab.verdict(str(scope), "two", True)
    assert ok, reason
    assert "2 scope entries for two" in reason, reason

    ok, reason = ab.verdict(str(scope), "three", True)
    assert not ok, "a programme the file does not carry must be refused"
    assert "carries no entry for programme 'three'" in reason, reason
    assert "one, two" in reason, reason


def test_a_scope_file_with_no_per_programme_rows_says_so(tmp_path):
    # A plain host list cannot be attributed to a programme. It is still accepted when the caller declared it as the
    # programme's written scope, but the verdict must not imply attribution it does not have.
    scope = tmp_path / "scope.txt"
    scope.write_text("example.com\n")
    ok, reason = ab.verdict(str(scope), "example", True)
    assert ok, reason
    assert "not attributable" in reason, reason
