"""One file claims the scope authority, and this repository is where it lives.

Found 2026-12-12: `Tawffik/bounty-targets` carried `scripts/recon/scope/authoritative_scope.yaml` (11 programmes, a
hand-maintained snapshot of 2026-12-03) while this repository carried the generated one (45 programmes). A lane told to
read "the scope" could pick either. The bounty-targets copy is now
`legacy-scope-snapshot-2026-12-03.yaml`, headed as provenance, and `Tawffik/bounty-targets/scripts/scope-one-authority.py`
fails if a second file claims the title again.

This test is the other half, in the repository that owns the file: exactly one `authoritative_scope.yaml` exists here,
it is the generated one, and nothing else in `scope/` claims the title in its opening lines.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPE = os.path.join(ROOT, "scope")
CLAIM = re.compile(r"authoritative\s+scope|the\s+only\s+file\s+.{0,40}\b(?:read|gate)", re.I)
CANONICAL = "authoritative_scope.yaml"


def test_no_authority_file_lives_in_the_repository():
    """Moved out on 13 December 2026: the records name live programmes, so the
    repository holds none of them. This used to assert exactly one copy here."""
    named = [n for n in os.listdir(SCOPE) if n == CANONICAL]
    assert named == [], named


def test_the_authority_is_the_generated_one():
    data = os.environ.get("BB_SCOPE_DATA")
    if not data:
        import pytest
        pytest.skip("BB_SCOPE_DATA is not set: the scope records live outside this repository")
    head = "".join(open(os.path.join(data, CANONICAL), encoding="utf-8").readlines()[:10])
    assert "generated" in head.lower(), head


def test_the_loader_refuses_to_run_without_the_data_dir():
    """No fallback to a copy in the tree: unset means stop, not guess."""
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if k != "BB_SCOPE_DATA"}
    cp = subprocess.run([sys.executable, os.path.join(SCOPE, "check_lanes.py"), "--self-check"],
                        capture_output=True, text=True, env=env)
    assert cp.returncode != 0, cp.stdout + cp.stderr
    assert "BB_SCOPE_DATA" in (cp.stdout + cp.stderr)


def test_nothing_else_in_scope_claims_the_title():
    offenders = []
    for name in sorted(os.listdir(SCOPE)):
        if name == CANONICAL or not name.endswith((".yaml", ".yml", ".md")):
            continue
        path = os.path.join(SCOPE, name)
        if not os.path.isfile(path):
            continue
        head = "".join(open(path, encoding="utf-8", errors="replace").readlines()[:25])
        if CLAIM.search(head) and "PROVENANCE, NOT AUTHORITY" not in head:
            offenders.append(name)
    assert not offenders, offenders
