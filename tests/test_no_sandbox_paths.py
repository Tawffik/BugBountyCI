"""No tracked path may point into a builder's sandbox.

Two consecutive patches from the same lane carried a symlink `results -> /tmp/fixture/results`,
and both times it reached `git add -A` before it was caught by a person reading the diff. A repo
that carries a symlink into somebody's /tmp does not clone usefully, and the file it points at is
not there for anyone else.

So the rule is a test rather than an eye: nothing tracked may be a symlink whose target is an
absolute path outside the repository, and nothing tracked may be named `results` - that name is a
run output directory, and the repository keeps none.
"""
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _index():
    """Every path the repository actually carries, as (mode, path) from the index.

    The rule below is about what the repository carries. Reading the working tree instead made this test fail on
    files nobody committed - the venv or node_modules a checkout builds for itself - while its message claimed to
    be about tracked paths (2026-12-17: two symlinks in a local `.venv` failed it). The index is the question the
    rule asks, and a symlink staged but not yet committed is in the index, so the check still fires before a push.
    """
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-s", "-z"],
                         capture_output=True, text=True)
    assert out.returncode == 0, (
        "cannot read the index: `git ls-files -s` failed in %s (%s)" % (REPO, out.stderr.strip()))
    entries = []
    for entry in out.stdout.split("\0"):
        if not entry:
            continue
        meta, _, path = entry.partition("\t")
        fields = meta.split()
        if len(fields) < 3:
            continue
        entries.append((fields[0], path))
    return entries


def _tracked_symlinks():
    out = []
    for mode, path in _index():
        if mode != "120000":
            continue
        target = os.readlink(REPO / path)
        if os.path.isabs(target):
            out.append((path, target))
    return out


def test_no_tracked_symlink_points_outside_the_repository():
    offenders = _tracked_symlinks()
    assert not offenders, (
        "tracked symlinks with absolute targets (a sandbox path committed by mistake):\n"
        + "\n".join("  %s -> %s" % (p, t) for p, t in offenders))


def test_no_tracked_path_is_named_results():
    offenders = [path for _mode, path in _index() if path.split("/")[-1] == "results"]
    assert not offenders, "a run-output path is tracked: %s" % ", ".join(offenders)
