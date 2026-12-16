#!/usr/bin/env python3
"""stale_write_check.py — catch a commit that silently reverts what landed one commit ago.

Why this exists
---------------
On 2026-12-16 a lane (this one) changed one line of `.github/workflows/request.yml` by
uploading a full copy of the file from a clone taken two minutes earlier. In those two
minutes another commit had added a `redact` input. The upload replaced the whole file, so
the commit that was meant to pin an action also deleted that input, and nothing caught it:
the workflow still parsed, the tests still passed, and the loss was only visible to someone
who read the file.

Git already knows. If a commit removes a line that landed within the last few commits, the
commit is either reverting a mistake deliberately or replacing a file it did not re-read.
The first is rare and can say so; the second is this defect. The window is the rule and it is
narrow on purpose: a line removed by a commit that did not just add it is not flagged,
because that is ordinary editing.

The window is commits, not lines, because the real case proved it: the `redact` block was
added two commits before the commit that deleted it, with a receipt commit in between, so a
"removed what its own parent added" rule would have missed it.

    python3 scripts/stale_write_check.py --repo . --range origin/main~30..origin/main
    python3 scripts/stale_write_check.py --repo . --commit HEAD

Two rules, and they answer different questions:

  block  a commit that drops five or more recently-added lines from one file. This is a shape,
         and a shape fires on innocent commits too - a deliberate revert is flagged, and so is
         a lane rewriting a file it has been iterating on. It is kept because a person can read
         the flag and say "that was me, on purpose", and because the shape is what a stale copy
         looks like from outside.
  names  a commit where a top-level name (function, class, module-level assignment) disappears
         from a Python file and the commit message does not name it. This is the rule that
         catches the actual loss rather than the shape: a rename passes because the message
         says so, and a silent removal fails whether or not the diff was a whole-file rewrite.
  refs   a commit that removes the last reference to a file that still exists. This is the
         non-Python version of the same loss: on 2026-12-16 a commit about arjun parameters
         deleted the only call to `scripts/report_guard.py` from the hunter workflow, and the
         script has sat there unused ever since. Measured over the forty commits before this
         rule existed: one flag, and it was that one. Not noisy.

Exit 1 when either rule fires.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys


def git(repo: str, *args: str) -> str:
    proc = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout


def git_ok(repo: str, *args: str) -> str:
    """Like git(), but an empty answer (exit 1) is an answer, not a failure."""
    proc = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return proc.stdout


def commits(repo: str, rev_range: str | None, commit: str | None) -> list[str]:
    if commit:
        return [git(repo, "rev-parse", commit).strip()]
    assert rev_range, "give --range or --commit"
    return [c for c in git(repo, "rev-list", "--no-merges", rev_range).split() if c]


def parent(repo: str, sha: str) -> str | None:
    out = git(repo, "rev-list", "--parents", "-n", "1", sha).split()
    return out[1] if len(out) > 1 else None


def blame_map(repo: str, rev: str, path: str) -> dict[str, str]:
    """line text -> the commit that introduced it at `rev` (last writer wins)."""
    try:
        out = git(repo, "blame", "--line-porcelain", rev, "--", path)
    except RuntimeError:
        return {}
    mapping: dict[str, str] = {}
    current = None
    for line in out.splitlines():
        if re.fullmatch(r"[0-9a-f]{40} \d+ \d+( \d+)?", line):
            current = line.split()[0]
        elif line.startswith("\t") and current:
            mapping[line[1:].strip()] = current
    return mapping


def removed_lines(repo: str, sha: str) -> dict[str, list[str]]:
    """file -> lines this commit removed (unified=0, so context is not included)."""
    diff = git(repo, "diff", "--unified=0", "--no-color", f"{sha}^", sha)
    out: dict[str, list[str]] = {}
    path = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:]
            out.setdefault(path, [])
        elif line.startswith("-") and not line.startswith("---") and path:
            text = line[1:].strip()
            if text:
                out[path].append(text)
    return out


def distance(repo: str, older: str, newer: str) -> int:
    """How many commits sit between `older` and `newer` on the path between them."""
    try:
        return int(git(repo, "rev-list", "--count", f"{older}..{newer}").strip())
    except (RuntimeError, ValueError):
        return 10 ** 6


def check(repo: str, rev_range: str | None, commit: str | None, window: int = 10,
          min_lines: int = 5) -> list[dict]:
    """Flag a commit that drops a block of recent work from one file.

    One recently-added line disappearing is ordinary editing (a rename, a reword, a moved
    import). A *block* of them going in one commit, with nothing put back, is the signature of
    a whole-file replacement from a stale copy. The threshold is what makes this a check and
    not a diary: over the forty commits before this file existed, the per-line rule flagged 9
    commits and 58 lines, nearly all of them ordinary edits; the block rule flags the one.
    """
    findings = []
    for sha in commits(repo, rev_range, commit):
        par = parent(repo, sha)
        if not par:
            continue
        for path, lines in removed_lines(repo, sha).items():
            blame = blame_map(repo, par, path)
            recent = []
            for text in lines:
                intro = blame.get(text)
                if not intro:
                    continue
                gap = distance(repo, intro, sha)
                if gap <= window:
                    recent.append({"commit": sha, "file": path, "line": text[:120],
                                   "introduced_by": intro, "commits_since": gap})
            if len(recent) >= min_lines:
                findings.extend(recent)
    return findings


def top_level_names(source: str) -> set[str]:
    """The names a Python file offers to its importers: functions, classes, module assignments."""
    import ast
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def blob(repo: str, rev: str, path: str) -> str | None:
    proc = subprocess.run(["git", "-C", repo, "show", f"{rev}:{path}"],
                          capture_output=True, text=True)
    return proc.stdout if proc.returncode == 0 else None


def name_losses(repo: str, rev_range: str | None, commit: str | None) -> list[dict]:
    """A top-level name that disappeared, with nothing in the message to say it should have."""
    findings = []
    for sha in commits(repo, rev_range, commit):
        par = parent(repo, sha)
        if not par:
            continue
        message = git(repo, "log", "-1", "--format=%B", sha).lower()
        for path in git(repo, "diff", "--name-only", "--diff-filter=M", f"{sha}^", sha).split():
            if not path.endswith(".py"):
                continue
            before, after = blob(repo, par, path), blob(repo, sha, path)
            if before is None or after is None:
                continue
            gone = top_level_names(before) - top_level_names(after)
            for name in sorted(gone):
                if name.lower() in message:
                    continue
                findings.append({"commit": sha, "file": path, "name": name})
    return findings


REF_PATTERN = re.compile(r"([A-Za-z0-9_./-]+\.(?:py|sh|ya?ml|json))")


def orphaned_references(repo: str, rev_range: str | None, commit: str | None) -> list[dict]:
    """A removed line named a file that still exists and nothing references any more."""
    findings = []
    head = git(repo, "rev-parse", "HEAD").strip()
    for sha in commits(repo, rev_range, commit):
        if not parent(repo, sha):
            continue
        diff = git(repo, "diff", "--unified=0", f"{sha}^", sha)
        seen = set()
        for line in diff.splitlines():
            if not line.startswith("-") or line.startswith("---"):
                continue
            for match in REF_PATTERN.findall(line):
                if match in seen:
                    continue
                seen.add(match)
                base = os.path.basename(match)
                if not base:
                    continue
                tracked = [t for t in git(repo, "ls-tree", "-r", "--name-only", head).splitlines()
                           if os.path.basename(t) == base]
                if not tracked:
                    continue  # the file is gone too; that is a deletion, not an orphan
                # A test that imports the file does not keep it alive in production: the
                # question is whether anything that runs still calls it. `report_guard.py`
                # is referenced by its own test and by nothing else, which is an orphan.
                refs = git_ok(repo, "grep", "-l", "-F", base, head, "--",
                           "*.py", "*.sh", "*.yml", "*.yaml", "*.json",
                           ":(exclude)tests/*", ":(exclude)*_test.py", ":(exclude)test_*.py")
                others = [r for r in refs.splitlines() if os.path.basename(r.split(":", 1)[-1]) != base]
                if not others:
                    findings.append({"commit": sha, "file": match, "base": base})
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--range", default=None)
    ap.add_argument("--commit", default=None)
    ap.add_argument("--window", type=int, default=10,
                    help="a removed line counts as recent when it landed within this many commits (default 10)")
    ap.add_argument("--min-lines", type=int, default=5,
                    help="how many recent lines one commit must drop from one file to be flagged (default 5)")
    a = ap.parse_args(argv)

    findings = check(a.repo, a.range, a.commit, a.window, a.min_lines)
    losses = name_losses(a.repo, a.range, a.commit)
    orphans = orphaned_references(a.repo, a.range, a.commit)
    for f in findings:
        print(f"::error::stale write (block): {f['commit'][:9]} drops a line {f['introduced_by'][:9]} "
              f"added {f['commits_since']} commit(s) earlier, in {f['file']}: {f['line']}")
    for f in losses:
        print(f"::error::stale write (names): {f['commit'][:9]} removes `{f['name']}` from "
              f"{f['file']} and the commit message does not name it")
    for f in orphans:
        print(f"::error::stale write (refs): {f['commit'][:9]} removes the last reference to "
              f"{f['file']}, which still exists")
    if not findings and not losses and not orphans:
        print("stale_write_check: no block dropped, no name lost unnamed, no file orphaned")
        return 0
    print(f"stale_write_check: {len(findings)} line(s) in {len({f['commit'] for f in findings})} "
          f"commit(s) drop recent work; {len(losses)} name(s) in "
          f"{len({f['commit'] for f in losses})} commit(s) disappear unnamed; "
          f"{len(orphans)} file(s) in {len({f['commit'] for f in orphans})} commit(s) orphaned")
    return 1


if __name__ == "__main__":
    sys.exit(main())
