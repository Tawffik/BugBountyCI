"""A commit that replaces a whole file from a stale copy silently reverts recent work.

On 2026-12-16 one commit changed a single line of `.github/workflows/request.yml` by uploading
a full copy taken two minutes earlier, and deleted a `redact` input another commit had added
in between. Nothing failed: the workflow parsed, the tests passed, and the loss was visible
only to someone reading the file. `scripts/stale_write_check.py` reads it out of git.

These cases are the proof the check can fail, and the proof it does not cry wolf on ordinary
editing - both matter, because a check that flags every refactor gets switched off.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "stale_write_check.py"


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def write(repo: Path, path: str, text: str) -> None:
    p = repo / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@t")
    git(repo, "config", "user.name", "t")
    return repo


def commit(repo: Path, msg: str) -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)


def run_check(repo: Path, rev: str) -> tuple[int, str]:
    proc = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(repo), "--commit", rev],
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


BASE = "\n".join(f"line {i}" for i in range(1, 7)) + "\n"
ADDED = "\n".join(f"new {i}" for i in range(1, 7)) + "\n"


def test_a_whole_file_replacement_is_flagged(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "f.yml", BASE)
    commit(repo, "base")
    write(repo, "f.yml", BASE + ADDED)
    commit(repo, "add a block")
    # the stale copy: the file goes back to BASE, dropping the block that just landed
    write(repo, "f.yml", BASE)
    commit(repo, "replaces the file from a copy that did not have the block")
    code, out = run_check(repo, "HEAD")
    assert code == 1, out
    assert "new 1" in out and "f.yml" in out, out


def test_ordinary_editing_is_not_flagged(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "f.yml", BASE)
    commit(repo, "base")
    # one line reworded, one line added: ordinary editing, one line of recent work touched
    write(repo, "f.yml", BASE.replace("line 2", "line two") + "extra\n")
    commit(repo, "reword a line")
    code, out = run_check(repo, "HEAD")
    assert code == 0, out


def test_an_old_line_disappearing_is_not_flagged(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "f.yml", BASE)
    commit(repo, "base")
    for i in range(12):
        write(repo, "f.yml", BASE + "".join(f"filler {i}-{j}\n" for j in range(3)))
        commit(repo, f"filler {i}")
    write(repo, "f.yml", "\n".join(f"line {i}" for i in (1, 3, 4, 5, 6)) + "\n"
          + "".join(f"filler 11-{j}\n" for j in range(3)))
    commit(repo, "drop a line from the base commit, long ago")
    code, out = run_check(repo, "HEAD")
    assert code == 0, out


def test_a_deliberate_revert_is_flagged_and_can_say_so(tmp_path):
    """The check cannot tell intent, and it should not pretend to: a revert is flagged too,
    and the commit message is where a person says the revert was the point."""
    repo = make_repo(tmp_path)
    write(repo, "f.yml", BASE)
    commit(repo, "base")
    write(repo, "f.yml", BASE + ADDED)
    commit(repo, "add a block")
    write(repo, "f.yml", BASE)
    commit(repo, "revert: the block above broke the file")
    code, out = run_check(repo, "HEAD")
    assert code == 1, out


# --- the names rule -------------------------------------------------------
# The block rule fires on a shape and is sometimes innocent (a deliberate revert, a lane
# rewriting a file it is iterating on). The names rule fires on the loss itself: a top-level
# name that disappears with nothing in the commit message to say it should have.

MODULE = '''\
"""probe."""


def kept():
    return 1


def removed_later():
    return 2


CONSTANT = 3
'''


def test_a_name_removed_with_nothing_said_is_flagged(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "m.py", MODULE)
    commit(repo, "base")
    write(repo, "m.py", MODULE.replace('def removed_later():\n    return 2\n\n\n', ''))
    commit(repo, "tidy a few things")
    code, out = run_check(repo, "HEAD")
    assert code == 1, out
    assert "removed_later" in out and "does not name it" in out, out


def test_the_same_removal_named_in_the_message_passes(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "m.py", MODULE)
    commit(repo, "base")
    write(repo, "m.py", MODULE.replace('def removed_later():\n    return 2\n\n\n', ''))
    commit(repo, "drop removed_later, it was never called")
    code, out = run_check(repo, "HEAD")
    assert code == 0, out


def test_a_rename_named_in_the_message_passes(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "m.py", MODULE)
    commit(repo, "base")
    write(repo, "m.py", MODULE.replace("removed_later", "renamed_later"))
    commit(repo, "rename removed_later to renamed_later")
    code, out = run_check(repo, "HEAD")
    assert code == 0, out


# --- the refs rule --------------------------------------------------------
# The non-Python version of the same loss: a commit removes the last thing that runs a file,
# and the file stays in the tree looking like it is part of the pipeline. 891b66a did exactly
# that to scripts/report_guard.py on 2026-12-16.

def test_removing_the_last_runtime_reference_is_flagged(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "tools/helper.sh", "echo hi\n")
    write(repo, "run.sh", "#!/bin/sh\ntools/helper.sh\n")
    # a test mentions it, which must not be enough to keep it alive
    write(repo, "tests/test_helper.py", "def test_x():\n    assert 'helper.sh'\n")
    commit(repo, "base")
    write(repo, "run.sh", "#!/bin/sh\necho nothing\n")
    commit(repo, "tidy the runner")
    code, out = run_check(repo, "HEAD")
    assert code == 1, out
    assert "report_guard" not in out
    assert "removes the last reference" in out and "helper.sh" in out, out


def test_a_reference_that_still_exists_elsewhere_is_not_flagged(tmp_path):
    repo = make_repo(tmp_path)
    write(repo, "tools/helper.sh", "echo hi\n")
    write(repo, "run.sh", "#!/bin/sh\ntools/helper.sh\n")
    write(repo, "other.sh", "#!/bin/sh\ntools/helper.sh\n")
    commit(repo, "base")
    write(repo, "run.sh", "#!/bin/sh\necho nothing\n")
    commit(repo, "tidy one runner, other.sh still calls it")
    code, out = run_check(repo, "HEAD")
    assert code == 0, out
