"""No tracked path may point into a builder's sandbox.

Two consecutive patches from the same lane carried a symlink `results -> /tmp/fixture/results`,
and both times it reached `git add -A` before it was caught by a person reading the diff. A repo
that carries a symlink into somebody's /tmp does not clone usefully, and the file it points at is
not there for anyone else.

So the rule is a test rather than an eye: nothing tracked may be a symlink whose target is an
absolute path outside the repository, and nothing tracked may be named `results` - that name is a
run output directory, and the repository keeps none.
"""
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _tracked_symlinks():
    out = []
    for path in REPO.rglob("*"):
        if ".git" in path.parts or not path.is_symlink():
            continue
        target = path.readlink()
        if target.is_absolute():
            out.append((path.relative_to(REPO).as_posix(), str(target)))
    return out


def test_no_tracked_symlink_points_outside_the_repository():
    offenders = _tracked_symlinks()
    assert not offenders, (
        "tracked symlinks with absolute targets (a sandbox path committed by mistake):\n"
        + "\n".join("  %s -> %s" % (p, t) for p, t in offenders))


def test_no_tracked_path_is_named_results():
    offenders = [p.relative_to(REPO).as_posix() for p in REPO.rglob("results")
                 if ".git" not in p.parts and p.is_file() or (p.is_symlink() and ".git" not in p.parts)]
    assert not offenders, "a run-output path is tracked: %s" % ", ".join(offenders)
