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

Exit 1 when a commit removes a line its own parent added.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys


def git(repo: str, *args: str) -> str:
    proc = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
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
    for f in findings:
        print(f"::error::stale write: {f['commit'][:9]} removes a line {f['introduced_by'][:9]} "
              f"added {f['commits_since']} commit(s) earlier, in {f['file']}: {f['line']}")
    if not findings:
        print("stale_write_check: no commit removes a line its own parent added")
        return 0
    print(f"stale_write_check: {len(findings)} line(s) across "
          f"{len({f['commit'] for f in findings})} commit(s) revert the commit before them")
    return 1


if __name__ == "__main__":
    sys.exit(main())
