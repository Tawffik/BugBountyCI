"""One authority per concern: `published_scope.yaml` may not widen what the generated authority allows.

The defect this closes, measured 2026-12-11: `scope/check_lanes.py --host gitlab.com` exited 0 while
`scope/authoritative_scope.yaml` holds gitlab `not_approved` with no enabled pattern, because `load()` appended
every `in_scope: true` row of `scope/published_scope.yaml` to its allow list. Two lists inside one gate, and the
weaker one decided. The owner's rule 56 refuses GitLab outright, so the gate was allowing a host the owner had
refused.
"""

import os as _os
import pytest as _pytest

pytestmark = _pytest.mark.skipif(
    not _os.environ.get("BB_SCOPE_DATA"),
    reason="BB_SCOPE_DATA is not set: these assertions read the scope records, which live outside the repository")
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(ROOT, "scope", "check_lanes.py")


def run(*args):
    p = subprocess.run([sys.executable, CHECK, *args], capture_output=True, text=True, cwd=ROOT)
    return p.returncode, p.stdout + p.stderr


def test_published_scope_cannot_allow_a_host_the_authority_refuses():
    rc, out = run("--host", "gitlab.com")
    assert rc == 1, "gitlab.com must be denied: the authority has gitlab not_approved, and rule 56 refuses it.\n" + out
    assert "DENY host gitlab.com" in out


def test_provenance_is_reported_and_not_honoured(tmp_path):
    """A published row the authority refuses is printed, and is still refused.

    This read the committed published_scope.yaml until 2026-12-15 and found gitlab there, which was the point:
    the file was hand-maintained and carried a row for a programme the authority holds as not approved. That file
    is generated from the authority now, so it can no longer carry one, and an assertion that needs a stale row to
    exist is a test that disappears with the data. The fixture carries the row instead, and the two things the
    test is for are both pinned: the report names the host, and the gate still refuses it.
    """
    import shutil
    d = tmp_path / "scope"
    d.mkdir()
    shutil.copy(os.path.join(os.environ["BB_SCOPE_DATA"], "authoritative_scope.yaml"),
                d / "authoritative_scope.yaml")
    (d / "published_scope.yaml").write_text(
        "hosts:\n - {host: gitlab.com, program: gitlab-h1, in_scope: true, source: 'https://x.invalid', "
        "as_of: '2026-12-03', rules_read: true}\n", encoding="utf-8")
    rc, out = run("--provenance", "--scope", str(d / "authoritative_scope.yaml"))
    assert rc == 0, out
    assert "PROVENANCE-ONLY gitlab.com" in out, out
    assert "not allowed" in out
    rc, out = run("--host", "gitlab.com", "--scope", str(d / "authoritative_scope.yaml"))
    assert rc == 1, out
    assert "DENY host gitlab.com" in out, out


def test_self_check_passes():
    rc, out = run("--self-check")
    assert rc == 0, out
    assert "self-check ok" in out


def test_an_allowed_host_still_passes():
    """The change must not break the allow side: a host the authority does name is still allowed."""
    import yaml
    data = os.environ.get("BB_SCOPE_DATA")
    if not data:
        import pytest
        pytest.skip("BB_SCOPE_DATA is not set: the scope records live outside this repository")
    d = yaml.safe_load(open(os.path.join(data, "authoritative_scope.yaml"), encoding="utf-8"))
    host = None
    for prog in d.get("programs", []):
        if prog.get("status") != "approved":
            continue
        for e in prog.get("in_scope", []):
            pat = e["pattern"]
            if pat.startswith("*."):
                host = "probe." + pat[2:]
            else:
                host = pat
            break
        if host:
            break
    assert host, "no approved programme with an in_scope pattern to test the allow side"
    rc, out = run("--host", host)
    assert rc == 0, f"{host} should be allowed by the authority.\n{out}"
